'use strict';
window.VigilynDashboard=(()=>{
 const L=VigilynLocale,H=L.h,E=L.escape,ids=['monitor','devices','risk','activity','cases','sources','models','patches','fleet','sites'];
 const defaults=ids.slice(0,7);
 const labels={monitor:'Live-Monitoring',devices:'Gerätestatus',risk:'Sicherheitslage',activity:'Ereignisaktivität',cases:'Priorisierte Vorfälle',sources:'Warnungen nach Quelle',models:'Mustererkennung',patches:'Patch-Übersicht',fleet:'Agent-Versionen',sites:'Standorte & Zonen'};
 const paths={monitor:'M3 12h4l3-7 4 14 3-7h4',devices:'M3 4h18v13H3z M9 21h6m-3-4v4',risk:'M12 3 3 7v5c0 5 4 8 9 10 5-2 9-5 9-10V7l-9-4Z M8 12l3 3 5-5',activity:'M4 20V10m5 10V4m5 16v-7m5 7V7',cases:'M12 3 2 21h20L12 3Z M12 9v4m0 4h.01',sources:'M12 12 4 5m8 7 8-7m-8 7v8 M4 3v4m16-4v4m-8 11v4',models:'M5 5h14v14H5z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3 M9 9h6v6H9z',patches:'M4 4h16v16H4z M8 12l3 3 5-6',fleet:'M4 4h16v6H4z M4 14h16v6H4z M8 7h.01M8 17h.01',sites:'M12 3h7v6h-7z M5 15h6v6H5z M16 15h6v6h-6z M15 9v3H8v3 M15 12h4v3',settings:'M4 6h16M4 12h16M4 18h16M8 3v6m8 0v6m-6 0v6'};
 const icon=k=>'<svg class="workspace-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="'+paths[k]+'"/></svg>';
 const num=v=>v==null?'—':E(L.number(v));
 let cache=null,layout=null,stamp=0,pending=false,epoch=0,err='',draft=null,saving=false,layoutRevision=0,period='30m',device='all';
 const dialog=()=>document.getElementById('dashboardDialog');
 const isLive=()=>ManPollResponse.isLive();
 const demoKey=()=> 'vigilyn-demo-dashboard:'+ManPollZones.session()?.id;
 function validate(a){return Array.isArray(a)&&a.length<=ids.length&&a.every(x=>ids.includes(x))&&new Set(a).size===a.length}
 function modules(){if(layout!==null)return layout;if(!isLive()){try{const a=JSON.parse(localStorage.getItem(demoKey()));if(validate(a))return a}catch{}}return [...defaults]}
 function invalidate(){epoch++;period='30m';device='all';cache=null;layout=null;pending=false;stamp=0;err='';draft=null;saving=false;layoutRevision++;const d=dialog();if(d?.open)d.close()}
 const section=(k,content,cls='')=>'<section class="panel dash-module '+cls+'" data-module="'+k+'"><div class="dash-module-head"><h2>'+icon(k)+H(labels[k])+'</h2></div>'+content+'</section>';
 function metric(label,v,sub='',cls=''){return '<div class="dash-kpi '+cls+'"><small>'+H(label)+'</small><strong>'+num(v)+'</strong><span>'+H(sub)+'</span></div>'}
 const periods={'30m':'30 Minuten','24h':'24 Stunden','7d':'7 Tage','30d':'30 Tage'};
 function graphTools(){return '<div class="dash-graph-tools"><label>'+H('Zeitraum')+'<select id="dashPeriod" aria-label="'+H('Zeitraum')+'">'+Object.entries(periods).map(([v,n])=>'<option value="'+v+'" '+(v===period?'selected':'')+'>'+H(n)+'</option>').join('')+'</select></label><label>'+H('Gerät')+'<select id="dashDevice" aria-label="'+H('Gerät')+'"><option value="all">'+H('Alle Geräte')+'</option>'+((cache?.device_options||[]).map(d=>'<option value="'+E(d.id)+'" '+(d.id===device?'selected':'')+'>'+E(d.label)+'</option>').join(''))+'</select></label></div>'}
 function graph(){
  if(!cache)return graphTools()+'<p class="dash-placeholder">'+H(err?'Keine aktuellen Serverdaten.':isLive()?'Messwerte werden geladen …':'Live-Monitoring benötigt einen verbundenen Server.')+'</p>';
  const pts=cache.series||[],latest=[...pts].reverse().find(p=>p.count>0);
  if(!latest)return graphTools()+'<p class="dash-placeholder">'+H('Keine Agentenmessungen im gewählten Zeitraum.')+'</p><p class="settings-muted">'+H('Es werden keine künstlichen Messwerte erzeugt.')+'</p>';
  const kinds=[['cpu_pct','CPU','var(--cyan)'],['memory_pct','RAM','#7f9ef3'],['disk_pct','Speicherplatz','#e6ac72']];
  const w=780,h=225,l=41,r=16,t=12,b=34,ph=h-t-b,pw=w-l-r,x=i=>l+pw*i/Math.max(1,pts.length-1),y=v=>t+ph*(1-v/100);
  let svg='<svg class="dash-chart" viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+H('CPU-, RAM- und Speicherplatzauslastung')+'">';
  for(let n=0;n<=4;n++){let v=n*25;svg+='<line x1="'+l+'" y1="'+y(v)+'" x2="'+(w-r)+'" y2="'+y(v)+'"/><text x="'+(l-8)+'" y="'+(y(v)+4)+'" text-anchor="end">'+v+'%</text>'}
  for(let i=0;i<pts.length;i+=Math.max(1,Math.floor((pts.length-1)/5))){svg+='<text x="'+x(i)+'" y="'+(h-10)+'" text-anchor="'+(i===0?'start':'middle')+'">'+E(period==='30m'?L.timeOnly(pts[i].at*1000):period==='24h'?L.timeOnly(pts[i].at*1000):L.dateOnly(pts[i].at*1000))+'</text>'}
  for(const [key,label,color] of kinds){
   let d='',prev=false;
   pts.forEach((p,i)=>{const v=p[key];if(typeof v!=='number'){prev=false;return}d+=(prev?'L':'M')+x(i).toFixed(2)+' '+y(v).toFixed(2)+' ';prev=true});
   svg+='<path d="'+d+'" stroke="'+color+'" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>';
   pts.forEach((p,i)=>{if(typeof p[key]==='number')svg+='<circle cx="'+x(i)+'" cy="'+y(p[key])+'" r="2.5" fill="'+color+'"><title>'+E(L.dateTime(p.at*1000))+' · '+H(label)+' '+num(p[key])+'% · '+p.count+' '+H('Geräte')+'</title></circle>'});
  }
  svg+='</svg>';
  return graphTools()+'<div class="dash-live-meta"><span class="dash-live-label"><i></i>'+H('Agentenmessungen')+'</span><span>'+H('Letztes Messintervall')+': '+E(L.dateTime(latest.at*1000))+'</span></div><div class="dash-chart-values">'+kinds.map(([key,label,c])=>'<div style="--series:'+c+'"><span>'+H(label)+'</span><strong>'+num(latest[key])+'<small>%</small></strong></div>').join('')+'</div>'+svg+'<div class="dash-chart-foot"><span>'+H(periods[period])+' · '+H('Durchschnitt gemeldeter Messwerte')+'</span><span>'+num(latest.count)+' / '+num(device==='all'?cache.devices:1)+' '+H('Geräte mit Messwerten')+'</span></div>';
 }
 function healthSummary(stats){const a=stats.agent_health;if(!a)return '';return '<div class="dash-health"><small>'+H('Agent-Prüfstatus')+'</small><div>'+[['reported','Basisdaten gemeldet'],['attention','Prüfung empfohlen'],['incomplete','Messdaten fehlen'],['offline','Offline'],['compatibility','Kompatibilitätstest']].filter(([k])=>a[k]).map(([k,n])=>'<span class="tag '+(k==='attention'?'warn':'')+'">'+E(a[k])+' '+H(n)+'</span>').join('')+'</div></div>'}
 function siteRows(sites){const ids=new Set(sites.map(s=>s.id));const seen=new Set();function level(parent,depth){return sites.filter(s=>(ids.has(s.parent)?s.parent:null)===parent&&!seen.has(s.id)).map(s=>{seen.add(s.id);return '<div class="dash-list-row dash-site" style="--level:'+Math.min(depth,5)+'"><span><strong>'+E(s.name)+'</strong><small>'+num(s.devices)+' '+H('Geräte')+' · '+num(s.isolated)+' '+H('Isoliert')+'</small></span><span class="dash-site-status"><i></i>'+num(s.online)+' / '+num(s.devices)+' '+H('Online')+'</span></div>'+level(s.id,depth+1)}).join('')}return level(null,0)}
 function render(content){
  const mods=modules(),live=isLive(),available=live&&cache,stats=cache||{};
  const blocks={
   monitor:()=>section('monitor',graph(),'dash-wide'),
   devices:()=>section('devices','<div class="dash-kpis">'+metric('Geräte',available?stats.devices:null,'Im gewählten Bereich')+metric('Online',available?stats.online:null,'Letzte 90 Sekunden','dash-good')+metric('Offline',available?stats.devices-stats.online:null,'Keine aktuelle Verbindung')+metric('Isoliert',available?stats.isolated:null,'Vom Agent gemeldet','dash-warn')+'</div><button class="table-link" data-page-link="response">'+H('Geräte anzeigen')+'</button>'),
   risk:()=>section('risk','<div class="dash-kpis">'+metric('Offene Server-Vorfälle',available?stats.open_cases:null,'Gespeicherte Hinweise')+metric('Kritische Vorfälle',available?stats.critical_cases:null,'Risiko ≥ 90 / 100','dash-warn')+metric('Höchstes Fallrisiko',available?stats.max_risk:null,'Heuristik, nicht Wahrscheinlichkeit')+metric('Ereignisse (30 min)',available?stats.events_30m:null,'Servereingänge')+'</div><button class="table-link" data-page-link="servercases">'+H('Server-Vorfälle')+'</button>'),
   activity:()=>section('activity',content.activity,'dash-wide'),
   cases:()=>section('cases',content.cases,'dash-wide'),
   sources:()=>section('sources',content.sources),
   models:()=>section('models',content.models),
   patches:()=>section('patches','<div class="dash-kpis">'+metric('Mögliche Schwachstellen',available?stats.patches?.candidates??0:null,'')+metric('CISA KEV',available?stats.patches?.kev??0:null,'','dash-warn')+metric('Update-Kandidaten',available?stats.patches?.updates??0:null,'')+metric('Veraltete Daten',available?stats.patches?.stale??0:null,'')+'</div><p class="settings-muted">'+H('Nur erfasste Software; keine automatische Patch-Installation.')+'</p><button class="table-link" data-page-link="security">'+H('Sicherheitscenter')+'</button>'),
   fleet:()=>section('fleet',available&&stats.fleet?.length?healthSummary(stats)+'<div class="dash-list">'+stats.fleet.map(f=>'<div class="dash-list-row"><span><strong>'+E(f.platform)+'</strong><small>v '+E(f.version)+'</small></span><strong>'+num(f.count)+'</strong></div>').join('')+'</div>':'<p class="dash-placeholder">'+H('Keine aktuellen Serverdaten.')+'</p>'),
   sites:()=>section('sites',available&&stats.sites?.length?'<div class="dash-list">'+siteRows(stats.sites)+'</div><p class="settings-muted">'+H('Logische Zonenstruktur, keine Netzwerkverbindungen.')+'</p>':'<p class="dash-placeholder">'+H('Keine aktuellen Serverdaten.')+'</p>','dash-wide'),
  };
  return '<div class="dash-heading"><div><h1>'+H('Sicherheitsübersicht')+'</h1><p class="subtitle">'+H('Deine Sicherheitslage im Überblick.')+'</p></div><div class="dash-toolbar"><span class="dash-connection"><i class="'+(available?'on':'')+'"></i>'+H(available?'Verbunden':live?'Keine aktuellen Serverdaten.':'Simulationsmodus')+'</span><button class="button secondary dash-button" id="dashboardCustomize" '+(live&&layout===null?'disabled':'')+'>'+icon('settings')+H('Dashboard anpassen')+'</button><button class="button secondary" data-action="export">'+H('Bericht exportieren')+'</button></div></div>'+
   (available?'<div class="dash-scope-info">'+H('Letzte Aktualisierung')+' · '+E(L.dateTime(cache.now*1000))+' · '+H('Automatisch alle 10 Sekunden')+'</div>':'')+
   '<div class="dashboard-grid">'+mods.map(k=>blocks[k]()).join('')+(!mods.length?'<section class="panel dash-wide dash-placeholder">'+H('Keine Module ausgewählt.')+'</section>':'')+'</div>';
 }
 async function refresh(){
  if(!isLive()||!ManPollResponse.isConnected()||ManPollResponse.locked()||pending||Date.now()-stamp<8000)return;
  const g=epoch,p=ManPollZones.session()?.id,rev=layoutRevision;pending=true;stamp=Date.now();
  try{const [zone,subtree]=ManPollZones.scopeKey();const next=await ManPollResponse.request('/api/admin/dashboard?zone='+encodeURIComponent(zone)+'&subtree='+(subtree?'1':'0')+'&period='+encodeURIComponent(period)+'&agent='+encodeURIComponent(device));
   if(g!==epoch||p!==ManPollZones.session()?.id||ManPollResponse.locked())return;
   if(!validate(next.modules)||!Array.isArray(next.series))throw Error('Invalid dashboard data');
   cache=next;if(rev===layoutRevision)layout=next.modules;err='';window.vigilynRender?.()
  }catch(e){if(g===epoch){cache=null;err=e.message;if(device!=='all'){device='all';stamp=0}window.vigilynRender?.()}}finally{if(g===epoch)pending=false}
 }
 function editor(){
  const d=dialog();if(!d||!draft)return;
  const order=[...draft,...ids.filter(k=>!draft.includes(k))];
  d.querySelector('#dashboardChoices').innerHTML=order.map(k=>{const i=draft.indexOf(k),on=i>=0;return '<div class="dash-choice"><label><input type="checkbox" data-module-check="'+k+'" '+(on?'checked':'')+'>'+icon(k)+'<span>'+H(labels[k])+'</span></label><div class="dash-order"><button type="button" class="icon-button" data-move="'+k+'" data-dir="-1" aria-label="'+H('Nach oben')+'" '+(!on||i===0?'disabled':'')+'>↑</button><button type="button" class="icon-button" data-move="'+k+'" data-dir="1" aria-label="'+H('Nach unten')+'" '+(!on||i===draft.length-1?'disabled':'')+'>↓</button></div></div>'}).join('')
 }
 function open(){if(ManPollResponse.locked()||(isLive()&&layout===null))return;draft=[...modules()];const d=dialog();
  d.innerHTML='<form id="dashboardForm"><div class="dialog-head"><div><h2>'+H('Dashboard anpassen')+'</h2><p>'+H('Module auswählen und Reihenfolge ändern.')+'</p></div><button type="button" class="icon-button" data-dash-cancel aria-label="'+H('Schließen')+'">×</button></div><div id="dashboardChoices"></div><p id="dashboardError" role="alert" class="zone-error"></p><div class="dialog-actions"><button type="button" class="button secondary" id="dashboardReset">'+H('Standard wiederherstellen')+'</button><button type="submit" class="button primary">'+H('Speichern')+'</button></div></form>';editor();d.showModal()}
 async function save(){
  if(saving||!draft||ManPollResponse.locked())return;const g=epoch,p=ManPollZones.session()?.id,choice=[...draft];saving=true;layoutRevision++;const btn=dialog().querySelector('[type=submit]');btn.disabled=true;
  try{if(isLive()){const r=await ManPollResponse.request('/api/admin/dashboard/layout',{modules:choice});if(g!==epoch||p!==ManPollZones.session()?.id)return;if(!validate(r.modules))throw Error('Invalid layout');layout=r.modules}
   else{localStorage.setItem(demoKey(),JSON.stringify(choice));layout=choice}
   dialog().close();draft=null;window.vigilynRender?.()
  }catch(e){if(g===epoch){const el=document.getElementById('dashboardError');if(el)el.textContent=e.message}}
  finally{if(g===epoch){saving=false;if(btn.isConnected)btn.disabled=false}}
 }
 function bind(){
  document.getElementById('dashboardCustomize')?.addEventListener('click',open);
  for(const [id,key] of [['dashPeriod','period'],['dashDevice','device']])document.getElementById(id)?.addEventListener('change',ev=>{if(key==='period')period=ev.target.value;else device=ev.target.value;epoch++;pending=false;stamp=0;refresh()});
  refresh();
 }
 const d=dialog();
 d.addEventListener('change',ev=>{const k=ev.target.dataset.moduleCheck;if(!ids.includes(k)||!draft||saving)return;if(ev.target.checked&&!draft.includes(k))draft.push(k);else if(!ev.target.checked)draft=draft.filter(x=>x!==k);editor()});
 d.addEventListener('click',ev=>{const b=ev.target.closest('button');if(!b||saving)return;if(b.hasAttribute('data-dash-cancel'))d.close();if(b.id==='dashboardReset'){draft=[...defaults];editor()}if(b.dataset.move&&draft){const i=draft.indexOf(b.dataset.move),j=i+Number(b.dataset.dir);if(i>=0&&j>=0&&j<draft.length){[draft[i],draft[j]]=[draft[j],draft[i]];editor()}}});
 d.addEventListener('submit',ev=>{ev.preventDefault();save()});
 return {render,bind,invalidate}
})();
