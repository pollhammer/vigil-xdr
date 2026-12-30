/* Logic tests using a minimal DOM stub, not browser/runtime UI tests. */
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const {webcrypto}=require('node:crypto'),{gunzipSync}=require('node:zlib');
const WEB=path.join(__dirname,'../dist'),assets=JSON.parse(fs.readFileSync(path.join(WEB,'installer-assets.json'),'utf8'));
const disk=new Map(),storage={getItem:k=>disk.get(k)||null,setItem:(k,v)=>disk.set(k,v)};
const tick=()=>new Promise(r=>setImmediate(r));
function env(){
 const els=new Map(),listeners={};
 function el(id){if(!els.has(id))els.set(id,{id,value:'',checked:false,disabled:false,isConnected:true,open:false,innerHTML:'',textContent:'',dataset:{},addEventListener(){},showModal(){this.open=true},close(){this.open=false},querySelectorAll(){return[]},querySelector(){return null},insertAdjacentHTML(_p,h){this.innerHTML+=h},classList:{toggle(){}}});return els.get(id)}
 const doc={documentElement:{dataset:{}},addEventListener(n,f){(listeners[n]??=[]).push(f)},getElementById:el,querySelector(sel){return sel.startsWith('#')?el(sel.slice(1)):null},querySelectorAll(){return[]}};
 const ctx={document:doc,console,TextEncoder,Uint8Array,DataView,Math,Date,JSON,Blob,Response,URL,crypto:webcrypto,localStorage:storage,location:{origin:'https://demo.invalid',protocol:'https:'},setTimeout,clearTimeout,setInterval,clearInterval,fetch:async u=>{
  if(u==='/api/mode')return {ok:false};
  if(u==='/installer-assets.json')return {ok:true,json:async()=>assets};
  if(u.startsWith('/launcher'))return new Response(fs.readFileSync(path.join(WEB,u.slice(1))));
  throw Error('unexpected '+u)
 },matchMedia:()=>({matches:false,addEventListener(){}})};
 ctx.window=ctx;vm.createContext(ctx);
 for(const f of ['locale.js','demo.js','zones.js','installer.js','response.js','settings.js'])vm.runInContext(fs.readFileSync(path.join(WEB,f),'utf8'),ctx,{filename:f});
 const R=ctx.ManPollResponse,Z=ctx.ManPollZones,D=ctx.ManPollDemo;
 R.init({scope(){},redraw(){},toast(){}});
 async function submit(kind,fields){
  for(const [id,value] of Object.entries(fields))el(id).value=value;
  const btn={disabled:false,isConnected:true};const form={id:'accountForm',dataset:{kind},querySelector:()=>btn};
  await Promise.all(listeners.submit.map(fn=>fn({target:form,preventDefault(){}})));
 }
 return {ctx,R,Z,D,el,submit,listeners}
}
(async()=>{
 const e=env();await tick();assert.equal(e.ctx.document.documentElement.dataset.theme,'dark');assert(e.R.locked());assert(e.R.renderLogin().includes('type="password"'));assert(!e.R.renderLogin().includes('demoLogin'));assert(!e.R.renderLogin().includes('Standort-Admin'));
 await e.submit('demo-setup',{loginName:'test-admin',loginPassword:'long-demo-password-123',setupRepeat:'long-demo-password-123'});
 assert(e.R.locked(),'Account setup must not auto-login');assert(!e.R.renderLogin().includes('test-admin'));assert(!JSON.stringify([...disk.values()]).includes('long-demo-password-123'));
 await e.submit('demo-login',{loginName:'test-admin',loginPassword:'wrong'});assert(e.R.locked(),'Incorrect password must not log in');
 await e.submit('demo-login',{loginName:'test-admin',loginPassword:'long-demo-password-123'});assert(!e.R.locked());assert(e.R.menu().includes('Design für alle'));assert(e.Z.zones().every(z=>z.perms.includes('wipe')));
 // A Wipe-authorized owner sees the dedicated action; the demo only creates a request.
 const click=async (env,dataset)=>Promise.all(env.listeners.click.map(fn=>fn({target:{closest:()=>({dataset,hasAttribute:()=>false})}})));
 assert(e.R.render().includes('Geräteübersicht'));assert(e.R.render().includes('device-table'));assert(e.R.render().includes('Finance Workstation'));
 for(const fn of e.listeners.input)fn({target:{id:'deviceSearch',value:'MacBook'}});
 assert(e.el('deviceRows').innerHTML.includes('MacBook'));assert(!e.el('deviceRows').innerHTML.includes('Finance Workstation'));
 for(const fn of e.listeners.input)fn({target:{id:'deviceSearch',value:''}});
 await click(e,{deviceDetail:'WS-FIN-023'});assert(e.el('responseDetail').innerHTML.includes('Remote-Wipe'));
 await click(e,{wipeOp:'request',wipeAgent:'WS-FIN-023'});assert(e.el('wipeDialog').open);assert(e.el('wipeDetail').innerHTML.includes('keine Daten entfernt'));
 e.el('wipeReason').value='Lost authorized managed device';e.el('wipeConfirm').value='WS-FIN-023';e.el('wipeAuthorized').checked=true;e.el('wipePassword').value='long-demo-password-123';
 const wf={id:'wipeForm',querySelector:()=>({disabled:false,isConnected:true})};await Promise.all(e.listeners.submit.map(fn=>fn({target:wf,preventDefault(){}})));
 assert.equal(e.D.state.wipes.length,1);assert.equal(e.D.state.wipes[0].status,'pending');assert(!e.el('wipeDialog').open);
 assert(e.el('responseDetail').innerHTML.includes('Wartet auf Freigabe'));
 assert(!e.el('responseDetail').innerHTML.includes('Freigabe prüfen'),'requester cannot approve own request');
 await click(e,{response:'wipe-policy'});assert(e.el('wipeDetail').innerHTML.includes('Einzelbestätigung'));
 const policyForm={id:'wipePolicyForm',querySelector:selector=>selector.includes('input')?{value:'single'}:{disabled:false,isConnected:true}};
 e.el('wipePolicyPassword').value='long-demo-password-123';await Promise.all(e.listeners.submit.map(fn=>fn({target:policyForm,preventDefault(){}})));
 assert.equal(e.D.state.wipePolicy,'single');
 await click(e,{deviceDetail:'EDGE-GW-02'});await click(e,{wipeOp:'request',wipeAgent:'EDGE-GW-02'});
 e.el('wipeReason').value='Authorized simulated device retirement';e.el('wipeConfirm').value='EDGE-GW-02';e.el('wipePassword').value='long-demo-password-123';
 await Promise.all(e.listeners.submit.map(fn=>fn({target:wf,preventDefault(){}})));
 assert.equal(e.D.state.wipes.find(w=>w.agent==='EDGE-GW-02').status,'approved');

 e.D.setTheme('owner','global','dark',true);const reader=await e.D.create('Read-only','test-reader');e.D.state.grants.push({id:'g-read',user_id:reader.user_id,zone_id:'finance',perms:['view'],inherit:false,name:'Read-only'});e.D.save();
 await Promise.all(e.listeners.click.map(fn=>fn({target:{closest:()=>({dataset:{account:'logout'},hasAttribute:()=>false})}})));
 assert(e.R.locked());assert.equal(e.ctx.document.documentElement.dataset.theme,'dark');
 await e.submit('demo-login',{loginName:'test-reader',loginPassword:reader.temporary_password});assert(e.R.locked());assert(e.R.renderLogin().includes('Startkennwort ändern'));
 await e.submit('password',{currentPassword:reader.temporary_password,newPassword:'reader-changed-password-123',repeatPassword:'reader-changed-password-123'});assert(!e.R.locked());assert(!e.R.menu().includes('Design für alle'));assert(!e.Z.can('finance','wipe'));await click(e,{deviceDetail:'WS-FIN-023'});assert(!e.el('responseDetail').innerHTML.includes('Remote-Wipe'));assert.deepEqual(Array.from(e.Z.zones().map(z=>z.id)),['finance']);
 await assert.rejects(e.D.login('test-reader',reader.temporary_password));
 const restarted=env();await tick();assert(restarted.R.locked(),'Reload must require login in demo');assert.equal(restarted.ctx.document.documentElement.dataset.theme,'dark');await restarted.submit('demo-login',{loginName:'test-admin',loginPassword:'long-demo-password-123'});assert(!restarted.R.locked());assert(restarted.Z.renderUsers().includes('Read-only'));
 const I=restarted.ctx.ManPollInstaller;
 assert.equal(I.controllerURL('https://xdr.example.test:8443').origin,'https://xdr.example.test:8443');
 assert.equal(I.controllerURL('http://localhost:8443').origin,'http://localhost:8443');
 assert.throws(()=>I.controllerURL('https://'));
 const original=Buffer.from('test abc'.repeat(20000));assert.deepEqual(gunzipSync(I.gzipStored(new Uint8Array(original))),original);
 // Test generation UX's explicit download link after async package creation.
 I.open({live:false,connected:false,zones:restarted.Z.enrollmentZones(),zone:'root'});
 assert(!restarted.el('installerDetail').innerHTML.includes('id="installController"'));assert(restarted.el('installerDetail').innerHTML.includes('macOS'));
 for(const [id,value] of Object.entries({installZone:'root',installLabel:'Test device'}))restarted.el(id).value=value;

 for(const fn of restarted.listeners.click)fn({target:{closest:()=>({dataset:{installer:'download'},hasAttribute:()=>false})}});
 for(let i=0;i<100&&!restarted.el('installResult').innerHTML.includes('Jetzt herunterladen');i++)await new Promise(r=>setTimeout(r,20));
 const html=restarted.el('installResult').innerHTML;
 assert(html.includes('Jetzt herunterladen'),html);assert(html.includes('manpoll-agent-ubuntu_0.13.0_all.deb'));
 const url=html.match(/href="(blob:[^"]+)"/)[1],b=Buffer.from(await (await fetch(url)).arrayBuffer());assert.equal(b.subarray(0,8).toString(),'!<arch>\n');URL.revokeObjectURL(url);
 // The macOS preview is an actual ZIP with launchd installer and monitoring modules, no live credential.
 const mac=Buffer.from(I.buildMac({controller:'https://manpoll.invalid',preview_only:true,enrollment_token:''},assets));
 assert.equal(mac.subarray(0,4).toString('hex'),'504b0304');
 for(const name of ['install.command','uninstall.command','monitor.py','pq_tls.py','bootstrap.json'])assert(mac.includes(Buffer.from(name)),name);
 assert(mac.includes(Buffer.from('com.manpoll.xdr.agent')));
 assert(mac.includes(Buffer.from('https://manpoll.invalid')));
 // Test the graph renderer with real chronological incidents and untrusted text.
 const graphSrc=fs.readFileSync(path.join(WEB,'app.js'),'utf8').split('function incidentGraph(c){')[1].split('function openCase(')[0];
 const events=[{id:'one',timestamp:'2026-01-01T10:00:00Z',risk:64,source:'endpoint',asset:'PC',actor:'scanner',action:'scanner <finding>',message:'Test'},{id:'two',timestamp:'2026-01-01T10:02:00Z',risk:90,source:'network',asset:'PC',actor:'scanner',action:'network signal',message:'Test'}];
 const graphContext=vm.createContext({X:{categories:{endpoint:'Endpoint',network:'Netzwerk'}},esc:v=>String(v).replaceAll('<','&lt;').replaceAll('>','&gt;'),time:t=>new Date(t).toISOString().slice(11,16),date:t=>new Date(t).toISOString(),color:()=> '#fff',analysis:{results:events},caseSource:'all',controllerTelemetry:true,demoMode:false,VigilynLocale:{dateOnly:t=>new Date(t).toISOString().slice(0,10)}});
 vm.runInContext('function incidentGraph(c){'+graphSrc,graphContext);
 const c={events,assets:['PC'],actors:['scanner'],sources:['endpoint','network']}; const chart=graphContext.incidentGraph(c);
 assert(chart.includes('Live · 10 s'));assert(chart.includes('polyline'));assert(chart.includes('scanner &lt;finding&gt;'));assert(!chart.includes('scanner <finding>'));
 graphContext.caseSource='network';const single=graphContext.incidentGraph(c);assert.equal((single.match(/class="incident-event"/g)||[]).length,1);
 const L=e.ctx.VigilynLocale;assert.equal(L.region().country,'AT');assert.equal(L.region().timezone,'Europe/Vienna');assert.equal(L.lang(),'de');assert(L.selectHTML().includes('🇦🇹'));assert.equal(L.languages.length,7);
 for(const [lang,flag,label] of L.languages){L.setPersonal(lang);assert(L.selectHTML().includes(flag));assert.equal(L.lang(),lang);assert(L.t('Einstellungen'));if(lang!=='de')assert.notEqual(L.t('Einstellungen'),'Einstellungen')}
 for(const [lang] of L.languages){L.setPersonal(lang);const row=e.ctx.VigilynSettings.checkRow({key:'proxy_agent',status:'pass',code:'ok',host:'<unsafe>',ip:'192.0.2.1',port:9444,group_policy:'X25519MLKEM768',classical_only:'rejected',days_left:365,latency_ms:25});assert(row.includes('X25519MLKEM768'));assert(row.includes('&lt;unsafe&gt;'));assert(!row.includes('<unsafe>'));assert.equal(row.includes('Verbindung und Zertifikat bestätigt'),lang==='de');assert.equal(row.includes('Abgewiesen'),lang==='de')}
 L.setPersonal('');L.setRegion({language:'en',country:'GB',timezone:'UTC',date_style:'short',hour_cycle:'h23'});assert.equal(L.t('Einstellungen'),'Settings');assert.equal(L.timeOnly('2026-01-01T12:00:00Z'),'12:00');
 L.setRegion({language:'de',country:'AT',timezone:'Europe/Vienna',date_style:'short',hour_cycle:'h23'});assert.equal(L.timeOnly('2026-01-01T12:00:00Z'),'13:00');
 console.log('Frontend logic: setup, wrong password rejection, logout, forced password change, zone scope, reload, dark login, package link and gzip fallback passed.');
})().catch(err=>{console.error(err);process.exit(1)});
