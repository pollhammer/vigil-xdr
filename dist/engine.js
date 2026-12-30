(function(root,factory){const api=factory();if(typeof module==='object')module.exports=api;else root.XDR=api;})(typeof globalThis==='object'?globalThis:this,function(){
'use strict';
const categories={endpoint:'Endpoint',identity:'Identität',network:'Netzwerk',cloud:'Cloud',ai:'KI / LLM'};
const ruleList=[
 {id:"BEH-01",name:"Verhaltensabweichung",domain:"endpoint",weight:65,desc:"Serverseitig bewertete Abweichung vom bestätigten Normalverhalten; keine bestätigte Infektion.",test:e=>e.actor==="vigilyn_behavior"&&has(e,"behavior_deviation")},
 {id:'AI-01',name:'Prompt-Injection-Verdacht',domain:'ai',weight:76,desc:'Erkennt protokollierte Injektionsindikatoren und verdächtige Instruktionswechsel.',test:e=>e.source==='ai'&&(has(e,'prompt_injection')||has(e,'instruction_override')||match(e,/prompt.injection|instruction.override|system.prompt manipulation|jailbreak attempt/))},
 {id:'AI-02',name:'Unerlaubter Agenten-Toolaufruf',domain:'ai',weight:85,desc:'Agent ruft ein nicht freigegebenes Tool auf oder überschreitet eine Berechtigung.',test:e=>e.source==='ai'&&(has(e,'unauthorized_tool')||has(e,'permission_violation')||match(e,/unauthori[sz]ed tool|tool.*denied|permission violation/))},
 {id:'AI-03',name:'Verdächtige KI-Datenweitergabe',domain:'ai',weight:88,desc:'DLP-Signal, sensibler Modelloutput oder verdächtiges Datenvolumen.',test:e=>e.source==='ai'&&(has(e,'sensitive_output')||has(e,'dlp_violation')||has(e,'data_leak')||match(e,/sensitive output|data leakage|dlp violation/)||(has(e,'external_destination')&&e.bytes>200000))},
 {id:'AI-04',name:'Wissensbasis-Manipulation',domain:'ai',weight:79,desc:'Protokollierte unautorisierte RAG-Änderung oder Datenintegritätsverletzung.',test:e=>e.source==='ai'&&(has(e,'rag_tampering')||has(e,'untrusted_document')||has(e,'training_poisoning')||match(e,/rag tamper|poisoning detected|document integrity violation/))},
 {id:'AI-05',name:'Modellzugriff / Missbrauch',domain:'ai',weight:68,desc:'Auffällige Modellaufrufe und Meldungen zu Rate-Limits oder Modellzugriffsrichtlinien.',test:e=>e.source==='ai'&&(has(e,'model_abuse')||has(e,'rate_limit_exceeded')||e.count>=100||match(e,/model abuse|model extraction alert|rate.limit exceeded/))},
 {id:'ID-01',name:'Anmeldeauffälligkeit',domain:'identity',weight:70,desc:'Ungewöhnliche Anmeldungen, gehäufte Fehlschläge und MFA-Indikatoren.',test:e=>e.source==='identity'&&(has(e,'impossible_travel')||has(e,'mfa_anomaly')||(e.action==='login_failed'&&e.count>=8)||match(e,/impossible travel|mfa anomaly/))},
 {id:'EP-01',name:'Verdächtige Endpunktaktivität',domain:'endpoint',weight:83,desc:'Endpoint-Agent meldet eine verdächtige Ausführung oder Schutzverletzung.',test:e=>e.source==='endpoint'&&(has(e,'suspicious_execution')||has(e,'malware_detected')||has(e,'tamper_detected')||match(e,/malware detected|suspicious execution|tamper detected/))},
 {id:'NW-01',name:'Auffälliger externer Datentransfer',domain:'network',weight:75,desc:'Externer Transfer mit DLP-Signal oder großem Datenvolumen.',test:e=>e.source==='network'&&(has(e,'exfiltration_alert')||(has(e,'external_destination')&&e.bytes>=10000000)||match(e,/exfiltration alert/))},
 {id:'CL-01',name:'Cloud-Berechtigungsänderung',domain:'cloud',weight:77,desc:'Cloud-Audit meldet ungewöhnliche Rechteausweitung oder unerlaubten Zugriff.',test:e=>e.source==='cloud'&&(has(e,'privilege_escalation')||has(e,'unauthorized_access')||match(e,/privilege escalation|unauthorized access/))}
];
function has(e,x){return e.indicators.includes(x)}
function match(e,r){return r.test(e.action+' '+e.message)}
const limit=(n,min,max)=>Math.max(min,Math.min(max,n));
const clean=(v,max=400)=>typeof v==='string'?v.slice(0,max):'';
function normalize(x,i=0){
 if(!x||typeof x!=='object'||Array.isArray(x))throw Error('Ereignis '+(i+1)+' ist kein Objekt.');
 const source=clean(x.source,40).toLowerCase();
 if(!categories[source])throw Error('Ereignis '+(i+1)+': unbekannte Quelle (endpoint, identity, network, cloud, ai).');
 const time=Date.parse(x.timestamp);
 if(!Number.isFinite(time))throw Error('Ereignis '+(i+1)+': timestamp fehlt oder ist ungültig.');
 const asset=clean(x.asset,100).trim(),actor=clean(x.actor,100).trim();
 if(!asset||!actor||!clean(x.action))throw Error('Ereignis '+(i+1)+': asset, actor und action sind erforderlich.');
 const num=(v,d=0)=>Number.isFinite(Number(v))&&v!==null&&v!==''?limit(Number(v),0,1e12):d;
 return {id:clean(x.id,90)||'EV-'+(i+1),timestamp:new Date(time).toISOString(),source,asset,actor,action:clean(x.action,150),message:clean(x.message,1000),bytes:num(x.bytes),count:num(x.count,1),indicators:Array.isArray(x.indicators)?x.indicators.filter(v=>typeof v==='string').slice(0,40).map(v=>v.slice(0,80).toLowerCase()):[],baseline:x.baseline===true};
}
function parse(text){
 if(text.length>5000000)throw Error('Datei größer als 5 MB.');
 let data; let t=text.replace(/^\uFEFF/,'').trim();
 if(!t)throw Error('Keine Ereignisse gefunden.');
 if(t[0]==='['){data=JSON.parse(t)}else{
  try{const j=JSON.parse(t);data=Array.isArray(j.events)?j.events:[j]}catch{data=t.split(/\r?\n/).filter(l=>l.trim()).map((line,i)=>{try{return JSON.parse(line)}catch{throw Error('Ungültiges JSON in Zeile '+(i+1))}})}
 }
 if(!Array.isArray(data)||data.length<1||data.length>5000)throw Error('Bitte 1 bis 5.000 Ereignisse importieren.');
 return data.map(normalize);
}
const feat=e=>[Math.log1p(e.bytes),Math.log1p(e.count),e.indicators.length,has(e,'external_destination')?1:0];
function train(events){
 const groups={};
 for(const e of events.filter(e=>e.baseline)) (groups[e.source]??=[]).push(feat(e));
 const models={};
 for(const [key,rows] of Object.entries(groups)){
  if(rows.length<8)continue;
  const sampled=rows.slice(0,400),dims=4;
  const mean=Array.from({length:dims},(_,j)=>sampled.reduce((s,r)=>s+r[j],0)/sampled.length);
  const sd=mean.map((v,j)=>Math.max([.8,.35,.5,.5][j],Math.sqrt(sampled.reduce((s,r)=>s+(r[j]-v)**2,0)/sampled.length)));
  const vec=r=>r.map((v,j)=>(v-mean[j])/sd[j]);
  const points=sampled.map(vec);
  function distance(v,skip=-1){let d=points.map((p,i)=>i===skip?Infinity:Math.sqrt(p.reduce((s,x,j)=>s+(x-v[j])**2,0))).sort((a,b)=>a-b);return d.slice(0,Math.min(5,points.length-1)).reduce((s,x)=>s+x,0)/Math.min(5,points.length-1)}
  const ds=points.map((p,i)=>distance(p,i)).sort((a,b)=>a-b);
  const threshold=Math.max(.65,ds[Math.floor(ds.length*.95)]*1.6);
  models[key]={n:rows.length,score:e=>{const d=distance(vec(feat(e)));return {distance:d,score:Math.round(limit((d/threshold-1)*25,0,100)),threshold}}};
 }return models
}
function analyze(events,{threshold=60,disabled=[]}={}){
 const models=train(events), results=[];
 for(const e of events){
  const hit=ruleList.filter(r=>!disabled.includes(r.id)&&r.test(e));
  const anomaly=models[e.source]?models[e.source].score(e):null;
  const rule=hit.reduce((s,r)=>Math.max(s,r.weight),0);
  const a=anomaly?.score||0;
  let risk=Math.round(limit(Math.max(rule,a*.86)+Math.min(rule,a)*.17+(hit.length>1?7:0),0,100));
  if(e.baseline)risk=0;
  results.push({...e,risk,hits:hit.map(r=>r.id),anomaly,alert:risk>=threshold&&!e.baseline});
 }
 const alerts=results.filter(e=>e.alert).sort((a,b)=>Date.parse(a.timestamp)-Date.parse(b.timestamp));
 const cases=[];
 for(const e of alerts){
  let group=cases.findLast(c=>Date.parse(e.timestamp)-Date.parse(c.last)<=30*60000&&(c.assets.includes(e.asset)||(e.actor!=='unknown'&&e.actor!=='vigilyn_behavior'&&c.actors.includes(e.actor))));
  if(!group){group={id:'XDR-'+(1001+cases.length),assets:[],actors:[],sources:[],events:[],last:e.timestamp};cases.push(group)}
  if(!group.assets.includes(e.asset))group.assets.push(e.asset);
  if(!group.actors.includes(e.actor))group.actors.push(e.actor);
  if(!group.sources.includes(e.source))group.sources.push(e.source);
  group.events.push(e);group.last=e.timestamp;
 }
 for(const c of cases){
  c.risk=limit(Math.max(...c.events.map(e=>e.risk))+(c.sources.length>1?6:0),0,100);
  c.severity=c.risk>=90?'Kritisch':c.risk>=75?'Hoch':'Mittel';
  const ai=c.events.some(e=>e.source==='ai');
  const top=c.events.slice().sort((a,b)=>b.risk-a.risk)[0];
  c.title=c.sources.length>1?(ai?'KI-übergreifende Angriffskette':'Quellenübergreifende Auffälligkeit'):(ruleList.find(r=>r.id===top.hits[0])?.name||'ML-Anomalie');
  c.ai=ai;
  c.recommendations=ai?['Betroffene Agenten- und Modellprotokolle prüfen und Belege sichern.','Tool-Freigaben, Identitäten und Datenrichtlinien überprüfen.','Bei bestätigtem Vorfall Zugriff gezielt über die zuständigen Systeme einschränken.']:['Ereignisse und betroffene Asset-Identität überprüfen.','Zugriffs- und Endpunktprotokolle sichern sowie legitime Änderungen abgleichen.','Bei bestätigtem Vorfall Eindämmung über autorisierte Administrationssysteme koordinieren.'];
 }
 return {results,alerts,cases:cases.sort((a,b)=>b.risk-a.risk),models};
}
// Train and correlate only within each zone; aggregate without mixing baselines or actors.
function analyzeScoped(events,opts={}){
 const by=new Map();for(const e of events){const z=e.zone_id||'root';if(!by.has(z))by.set(z,[]);by.get(z).push(e)}
 const result={results:[],alerts:[],cases:[],models:{}};
 for(const [zone,rows] of by){const a=analyze(rows,opts);result.results.push(...a.results);result.alerts.push(...a.alerts);Object.assign(result.models,a.models);for(const c of a.cases){c.id=c.id+'-'+zone;c.zone_id=zone;result.cases.push(c)}}
 result.results.sort((a,b)=>Date.parse(a.timestamp)-Date.parse(b.timestamp));result.alerts.sort((a,b)=>Date.parse(a.timestamp)-Date.parse(b.timestamp));result.cases.sort((a,b)=>b.risk-a.risk);return result
}
function demo(){
 let seed=8141; const rnd=()=>((seed=(seed*1664525+1013904223)>>>0)/4294967296);
 const now=Date.now(), ts=m=>new Date(now-m*60000).toISOString();
 const srcs=Object.keys(categories), assets=['WS-FIN-023','ID-SERVICE-01','EDGE-GW-02','CLOUD-EU-01','AGENT-RAG-07'];
 let e=[];const add=(m,source,asset,actor,action,message,bytes,count,indicators=[],baseline=false)=>e.push({id:'EV-'+String(e.length+1).padStart(4,'0'),timestamp:ts(m),source,asset,actor,action,message,bytes,count,indicators,baseline});
 for(let i=0;i<140;i++){let s=srcs[i%5];add(1430-i*9,s,assets[i%5],['anna.m','svc-auth','svc-gateway','svc-cloud','svc-ai'][i%5],['heartbeat','login_success','connection','audit_read','model_request'][i%5],'Reguläres Referenzereignis',Math.floor(rnd()*15000+500),Math.floor(rnd()*5+1),[],true)}
 for(let i=0;i<56;i++){let s=srcs[i%5];add(420-i*6,s,assets[i%5],['anna.m','svc-auth','svc-gateway','svc-cloud','svc-ai'][i%5],['heartbeat','login_success','connection','audit_read','model_request'][i%5],'Reguläres Testereignis',Math.floor(rnd()*15000+500),Math.floor(rnd()*5+1))}
 add(76,'ai','AGENT-RAG-07','svc-ai','rag_write','Integritätsverletzung bei Dokumentimport',18000,4,['rag_tampering']);
 add(71,'ai','AGENT-RAG-07','svc-ai','prompt_check','Gateway meldet einen Prompt-Injection-Verdacht',5500,8,['prompt_injection']);
 add(67,'ai','AGENT-RAG-07','svc-ai','tool_call','Nicht freigegebener Tool-Aufruf erkannt',40000,24,['unauthorized_tool']);
 add(63,'cloud','CLOUD-EU-01','svc-ai','access_audit','Nicht autorisierter Zugriff im Cloud-Audit',35000,12,['unauthorized_access']);
 add(59,'network','EDGE-GW-02','svc-ai','transfer','DLP-Warnung zu externem Ziel',28500000,32,['external_destination','exfiltration_alert']);
 add(53,'ai','AGENT-RAG-07','svc-ai','output_check','Sensitiver Modelloutput gemeldet',900000,11,['sensitive_output','external_destination']);
 add(120,'identity','ID-SERVICE-01','max.k','login_failed','Mehrere ungewöhnliche Anmeldeversuche',800,19,['mfa_anomaly']);
 add(115,'endpoint','WS-FIN-023','max.k','process_alert','EDR meldet verdächtige Ausführung',18000,7,['suspicious_execution']);
 add(45,'cloud','CLOUD-EU-02','svc-ops','iam_change','Ungewöhnliche Berechtigungsänderung',4200,3,['privilege_escalation']);
 add(22,'ai','AGENT-CHAT-02','svc-chat','model_request','Ungewöhnliche Anfragerate ohne Regelindikator',25000,82,[]);
 add(15,'ai','AGENT-SUPPORT-04','svc-support','model_request','Rate-Limit-Ereignis aus Gateway',50000,140,['rate_limit_exceeded']);
 return e.map(normalize);
}
return {categories,ruleList,normalize,parse,train,analyze,analyzeScoped,demo};
});
