'use strict';
window.VigilInstaller=(()=>{
const enc=new TextEncoder(), bytes=x=>typeof x==='string'?enc.encode(x):x;
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function concat(parts){let out=new Uint8Array(parts.reduce((n,a)=>n+a.length,0)),offset=0;for(const p of parts){out.set(p,offset);offset+=p.length}return out}
function put(arr,offset,s,max){const b=enc.encode(s);if(b.length>max)throw Error('Paketfeld zu lang');arr.set(b,offset)}
function oct(n,len){return (n.toString(8).padStart(len-1,'0')+'\0')}
function tar(entries){
 let parts=[];
 for(const entry of entries){
  const [name,content,mode=0o644,type='0']=entry,b=bytes(content),head=new Uint8Array(512);
  put(head,0,name,100);put(head,100,oct(mode,8),8);put(head,108,oct(0,8),8);put(head,116,oct(0,8),8);put(head,124,oct(b.length,12),12);put(head,136,oct(Math.floor(Date.now()/1000),12),12);head.fill(32,148,156);put(head,156,type,1);
  put(head,257,'ustar\0',6);put(head,263,'00',2);put(head,265,'root',32);put(head,297,'root',32);
  let sum=head.reduce((a,x)=>a+x,0);put(head,148,sum.toString(8).padStart(6,'0')+'\0 ',8);parts.push(head,b,new Uint8Array((512-b.length%512)%512));
 }
 parts.push(new Uint8Array(1024));return concat(parts)
}
function gzipStored(b){
 const parts=[new Uint8Array([31,139,8,0,0,0,0,0,0,255])];
 for(let off=0;off<b.length||off===0;){const n=Math.min(65535,b.length-off),last=off+n===b.length,inv=(~n)&65535;parts.push(new Uint8Array([last?1:0,n&255,n>>>8,inv&255,inv>>>8]),b.subarray(off,off+n));off+=n;if(last)break}
 const tail=new Uint8Array(8),view=new DataView(tail.buffer);view.setUint32(0,crc32(b),true);view.setUint32(4,b.length>>>0,true);parts.push(tail);return concat(parts)
}
async function gzip(b){
 if(typeof CompressionStream==='function'){try{const stream=new Blob([b]).stream().pipeThrough(new CompressionStream('gzip'));return new Uint8Array(await new Response(stream).arrayBuffer())}catch{}}
 return gzipStored(b)
}
function ar(members){
 const parts=[enc.encode('!<arch>\n')];for(const [name,data] of members){
  const h=name.padEnd(16)+String(Math.floor(Date.now()/1000)).padEnd(12)+'0'.padEnd(6)+'0'.padEnd(6)+'100644'.padEnd(8)+String(data.length).padEnd(10)+'`\n';
  if(h.length!==60)throw Error('Ungültiger Paket-Header');parts.push(enc.encode(h),data);if(data.length%2)parts.push(enc.encode('\n'));
 }return concat(parts)
}
function crc32(data){let crc=0xffffffff;for(let i=0;i<data.length;i++){crc^=data[i];for(let j=0;j<8;j++)crc=(crc>>>1)^((crc&1)?0xedb88320:0)}return(crc^0xffffffff)>>>0}
function zip(entries){
 let parts=[],central=[],offset=0,cdSize=0;
 for(const [name,value] of entries){const n=bytes(name),b=bytes(value),crc=crc32(b),l=new Uint8Array(30),c=new Uint8Array(46),lv=new DataView(l.buffer),cv=new DataView(c.buffer);
  lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint16(6,0x800,true);lv.setUint16(12,0x5821,true);lv.setUint32(14,crc,true);lv.setUint32(18,b.length,true);lv.setUint32(22,b.length,true);lv.setUint16(26,n.length,true);
  cv.setUint32(0,0x02014b50,true);cv.setUint16(4,0x0314,true);cv.setUint16(6,20,true);cv.setUint16(8,0x800,true);cv.setUint16(14,0x5821,true);cv.setUint32(16,crc,true);cv.setUint32(20,b.length,true);cv.setUint32(24,b.length,true);cv.setUint16(28,n.length,true);cv.setUint32(38,((name.endsWith('.command')?0o100755:0o100644)<<16)>>>0,true);cv.setUint32(42,offset,true);
  parts.push(l,n,b);central.push(c,n);offset+=l.length+n.length+b.length;cdSize+=c.length+n.length;
 }
 let end=new Uint8Array(22),v=new DataView(end.buffer);v.setUint32(0,0x06054b50,true);v.setUint16(8,entries.length,true);v.setUint16(10,entries.length,true);v.setUint32(12,cdSize,true);v.setUint32(16,offset,true);return concat([...parts,...central,end])
}
async function buildDeb(config,assets){
 const control='Package: vigil-agent\nVersion: 0.24.0\nSection: admin\nPriority: optional\nArchitecture: all\nConflicts: manpoll-agent\nDepends: python3 (>= 3.10), ca-certificates, adduser, systemd\nMaintainer: Vigil XDR <local@invalid>\nDescription: Vigil XDR authorized dry-run endpoint agent\n Automatic one-time enrollment and heartbeat; no active firewall changes.\n';
 let post=assets.postinst;
 if(!config.enrollment_token||!config.autostart)post=post.replace('systemctl enable --now vigil-agent.service',"printf '%s\\n' 'Vigil: automatic start disabled; review endpoint configuration and run systemctl enable --now vigil-agent.service when ready.'");
 const ct=tar([['./control',control],['./postinst',post,0o755],['./prerm',assets.prerm,0o755],['./postrm',assets.postrm,0o755]]);
 const dt=tar([['./usr/lib/vigil-agent/','',0o755,'5'],['./usr/share/vigil-agent/','',0o755,'5'],['./usr/lib/vigil-agent/agent.py',assets.agent,0o644],['./usr/lib/vigil-agent/monitor.py',assets.monitor,0o644],['./usr/lib/vigil-agent/pq_tls.py',assets.pqTls,0o644],['./usr/lib/vigil-agent/agent_update.py',assets.agentUpdate,0o644],['./usr/lib/vigil-agent/pq-openssl.cnf',assets.pqConfig,0o644],['./usr/share/vigil-agent/LICENSE',assets.license,0o644],['./usr/share/vigil-agent/NOTICE',assets.notice,0o644],['./usr/share/vigil-agent/bootstrap.json',JSON.stringify(config,null,2),0o600],['./usr/share/vigil-agent/README.txt','Vigil XDR – Geräte-Agent\nInstallation: sudo apt install ./vigil-agent-*.deb\nStatus: systemctl status vigil-agent\nVorlagen können sich nicht registrieren. Echten Installer im eigenen Kontrollserver erstellen.\nNur autorisierte Geräte, Dry Run.\n',0o644],['./lib/systemd/system/vigil-agent.service',assets.service,0o644]]);
 return ar([['debian-binary',enc.encode('2.0\n')],['control.tar.gz',await gzip(ct)],['data.tar.gz',await gzip(dt)]])
}
function buildExe(config,assets,launcher){
 const payload=zip([['__main__.py',assets.windows],['agent.py',assets.agent],['monitor.py',assets.monitor],['pq_tls.py',assets.pqTls],['agent_update.py',assets.agentUpdate],['pq-openssl.cnf',assets.pqConfig],['windows_service.py',assets.windowsService],['bootstrap.json',JSON.stringify(config,null,2)],['DISTLIB-LICENSE.txt',assets.distlibLicense],['LICENSE',assets.license],['NOTICE',assets.notice]]);
 return concat([launcher,enc.encode('#!python.exe\n'),payload]);
}
function buildAndroid(config,assets){return zip([...Object.entries(assets.android),['app/src/main/assets/bootstrap.json',JSON.stringify({controller:config.controller,enrollment_token:config.enrollment_token},null,2)]])}
function buildMac(config,a){return zip([...Object.entries(a.macos),['LICENSE',a.license],['NOTICE',a.notice],['agent.py',a.agent],['monitor.py',a.monitor],['pq_tls.py',a.pqTls],['agent_update.py',a.agentUpdate],['pq-openssl.cnf',a.pqConfig],['bootstrap.json',JSON.stringify(config,null,2)]])}
let ctx=null,assetsCache=null,os='ubuntu',generating=false,downloadURL=null;
async function assets(){if(assetsCache)return assetsCache;const r=await fetch('/installer-assets.json',{cache:'no-store'});if(!r.ok)throw Error('Paketdateien nicht erreichbar. Bitte Seite neu laden.');const a=await r.json();if(!a.agent||!a.monitor||!a.windowsService||!a.macos||!a.pqTls||!a.agentUpdate||!a.pqConfig||!a.android||!a.license||!a.notice)throw Error('Paketdateien sind unvollständig. Bitte Seite neu laden.');return assetsCache=a}
function clearDownload(){if(downloadURL){URL.revokeObjectURL(downloadURL);downloadURL=null}}
function controllerURL(raw){let u;try{u=new URL(raw)}catch{throw Error('Serveradresse fehlt. Starte den eigenen Vigil-Kontrollserver.')}if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.search||u.hash||u.pathname!=='/')throw Error('Ungültige Serveradresse des Kontrollservers');return u}
const windows=()=>os==='windows'||os==='windowsarm';
const systemName=()=>({ubuntu:'Ubuntu · DEB',debian:'Debian · DEB',windows:'Windows x64 · EXE',windowsarm:'Windows ARM64 · EXE',macos:'macOS · Installer-ZIP',android:'Android · Test-APK'}[os]);
const platform=()=>windows()?'Windows':os==='android'?'Android':os==='macos'?'macOS':'Linux';
function configFromForm(connection,targetPlatform){
 const label=document.getElementById('installLabel').value.trim();if(!label||label.length>80)throw Error('Bitte einen Gerätenamen (maximal 80 Zeichen) eingeben.');
 const zoneId=document.getElementById('installZone').value;
 if(!ctx.zoneTokenMode&&!zoneId)throw Error('Bitte eine Zone auswählen.');
 const setup=connection||ctx.connection||{};
 const origin=ctx.live?controllerURL(setup.origin||location.origin).origin:'https://vigil.invalid';
 const pq=ctx.live&&setup.pq_required===true;
 if(pq&&targetPlatform==='Android')throw Error('Android unterstützt den Quantum-Safe-Endpunkt noch nicht.');
 if(ctx.live&&targetPlatform==='Android'&&!origin.startsWith('https:'))throw Error('Android-Test-APK verlangt einen HTTPS-Kompatibilitätsserver.');
 if(ctx.live&&origin.startsWith('http:')&&(!setup.dev_http||!['localhost','127.0.0.1','[::1]'].includes(new URL(origin).hostname)))throw Error('Agenten benötigen HTTPS. HTTP nur für einen ausdrücklichen lokalen Test.');
 return {controller:origin,enrollment_token:'',zone_id:zoneId,label,management_ipv4:null,ca_pem:ctx.live?setup.ca_pem||null:null,pq_required:pq,heartbeat:10,autostart:ctx.live,service_mode:true,enforce:false,auto_allowed:false,dev_http:ctx.live&&setup.dev_http===true,event_file:null,scan_path:null,remediation_allowed:false,auto_remediation_allowed:false,stop_confirmed_processes:false,preview_only:!ctx.live}
}
const html=()=>`<div class="dialog-head"><div><h2 data-i18n="Gerät hinzufügen">Gerät hinzufügen</h2><p class="subtitle">Betriebssystem, Zone und Gerätename wählen. Den Rest übernimmt Vigil.</p></div><button class="icon-button" data-installer="close" aria-label="Schließen">×</button></div>
<div class="installer-layout">
 <div>
 <div class="install-step"><h3 data-i18n="Betriebssystem">Betriebssystem</h3><div class="install-os-grid">
 ${[['windows','▦','Windows x64','.exe'],['windowsarm','▦','Windows ARM64','.exe'],['macos','◈','macOS','Installer .zip'],['ubuntu','◎','Ubuntu','.deb'],['debian','◈','Debian','.deb'],['android','▤','Android','Test-APK']].map(([id,ic,title,ext])=>`<button class="install-os ${os===id?'selected':''}" data-install-os="${id}" type="button" ${id==='android'&&ctx.connection?.pq_required?'disabled title="Android unterstützt PQ-TLS noch nicht"':''}><span class="install-os-icon">${ic}</span><strong>${title}</strong><small>${ext}</small></button>`).join('')}
 </div><div id="installOsHint" class="install-hint"></div><p class="install-muted"><a href="https://github.com/pollhammer/vigil-xdr/actions/workflows/android-apk.yml" target="_blank" rel="noopener noreferrer">Android Test-APK · GitHub Actions</a> · Nur Kompatibilitätsregistrierung.</p>
 ${ctx.live&&ctx.connection?.pq_required&&ctx.connected?'<p class="install-muted"><a href="https://github.com/pollhammer/vigil-xdr/actions/workflows/android-pq-probe.yml" target="_blank" rel="noopener noreferrer">Android ARM64 PQ-Test-APK · GitHub Actions</a> · Nur TLS-Prüfung, keine Registrierung.</p><button class="button secondary" type="button" data-installer="pq-probe-profile">PQ-Testprofil ohne Token erstellen</button>':''}</div>
 <div class="install-step"><h3>Gerät zuordnen</h3><label class="field-label" for="installZone" data-i18n="Zone">Zone</label><select class="resp-field" id="installZone">${ctx.zoneTokenMode?'<option value="">Durch Zonentoken festgelegt</option>':(ctx.zones||[]).map(z=>`<option value="${esc(z.id)}" ${ctx.zone===z.id?'selected':''}>${esc(z.name)}</option>`).join('')}</select>
 <label class="field-label" for="installLabel" data-i18n="Gerätename">Gerätename</label><input id="installLabel" class="resp-field" maxlength="80" placeholder="z. B. MacBook-Buchhaltung" required autocomplete="off">
 ${ctx.zoneTokenMode?'<label class="field-label" for="installZoneCredential">Zonentoken zur einmaligen Registrierung</label><input id="installZoneCredential" class="resp-field" type="password" autocomplete="off" placeholder="mp_zone_…">':''}
 </div>
 <div class="install-step"><h3>Automatische Konfiguration</h3><div class="install-safety"><span>◈</span><div><strong>${ctx.live?(ctx.connection?.pq_required?'Quantum-Safe TLS · eigene Zertifizierungsstelle':'HTTPS / lokale Testverbindung, PQ nicht eingerichtet'):'Vorschau – keine echte Serverbindung'}</strong><p>${ctx.live?'Serveradresse, öffentlicher Vertrauensanker und einmaliger Registrierungscode werden automatisch eingebettet. Der Agent startet als sichtbarer Systemdienst im Monitoring-/Testmodus.':'Der echte Controller erzeugt die Serveradresse, Zertifikate und Registrierungscodes. Hier entstehen nur nicht registrierbare Vorlagen.'}</p></div></div></div>
 </div>
 <aside class="install-review"><div class="install-review-inner"><h3 id="installSummaryOS"></h3><dl><dt>Serveradresse (automatisch)</dt><dd id="installSummaryURL"></dd><dt>Registrierung</dt><dd>${ctx.live?'Einmalig, 120 Minuten':'Vorschau'}</dd><dt>Ausführung</dt><dd id="installMode">Systemdienst · Testmodus</dd><dt>Verbindung</dt><dd>${ctx.connection?.pq_required?'TLS 1.3 · Hybrid-PQ':ctx.live?'Servervorgabe':'Nur Vorlage'}</dd></dl><div id="installSummaryWarn" class="install-review-note"></div><button id="installGenerate" class="button primary install-download" data-installer="download" data-i18n="Installationsdatei erstellen">Installationsdatei erstellen</button><div id="installResult" role="status" aria-live="polite"></div><p class="install-muted">Der Registrierungscode in der Datei ist vertraulich. Nur an den vorgesehenen Geräteadministrator geben.</p></div></aside>
</div>`;
function update(){
 const root=document.getElementById('installerDetail');if(!root)return;
 root.querySelectorAll('[data-install-os]').forEach(x=>x.classList.toggle('selected',x.dataset.installOs===os));
 document.getElementById('installOsHint').textContent=windows()?'Windows-Systemdienst · Python 3.10+ systemweit · Administratorbestätigung':os==='macos'?'macOS launchd-Systemdienst · Intel und Apple Silicon · Python 3.10+ · ZIP entpacken und sh install.command ausführen':os==='android'?'Test-APK aus GitHub Actions; separates Registrierungsprofil, Vordergrund-Heartbeat, kein PQ.':'DEB-Paket · systemd-Dienst · Python 3.10+';
 document.getElementById('installSummaryOS').textContent=systemName();document.getElementById('installSummaryURL').textContent=ctx.live?(ctx.connection?.origin||location.origin):'Im eigenen Kontrollserver';
 document.getElementById('installMode').textContent=os==='android'?'App im Vordergrund':'Systemdienst · Testmodus';
 document.getElementById('installSummaryWarn').textContent=(ctx.connection?.pq_required?'Python muss mit OpenSSL 3.5+ verbunden sein. Kein klassischer Rückfall. ':'')+(windows()?'EXE nicht digital signiert; als Administrator starten.':os==='macos'?'Nicht notarisiert; Installer-ZIP, kein .pkg.':os==='android'?'Test-APK separat aus GitHub Actions laden. Das Profil enthält den vertraulichen Einmal-Code und die öffentliche CA.':'Installation: sudo apt install ./vigil-agent-*.deb');
 document.getElementById('installGenerate').textContent=os==='android'?'Android-Profil erstellen':os==='macos'?'macOS-Installer erstellen':windows()?'EXE erstellen':'DEB erstellen';
}
function open(c){clearDownload();ctx=c;os='ubuntu';const dlg=document.getElementById('installerDialog');document.getElementById('installerDetail').innerHTML=html();update();dlg.showModal()}
async function generate(){
 if(generating)return;
 const root=document.getElementById('installerDetail'),result=document.getElementById('installResult'),btn=document.getElementById('installGenerate');if(!result||!btn)return;
 clearDownload();result.textContent='';generating=true;btn.disabled=true;const original=btn.textContent;btn.textContent='Datei wird erstellt …';let issued=null;
 const fields=[...root.querySelectorAll('input,select,[data-install-os]')].map(el=>[el,el.disabled]);
 try{
  const target=os,targetPlatform=platform(),architecture=os==='windowsarm'?'arm64':'x64';let c=configFromForm(ctx.connection,targetPlatform),zoneId=c.zone_id,label=c.label,zt=document.getElementById('installZoneCredential')?.value.trim();
  fields.forEach(([el])=>el.disabled=true);const a=await assets();let launcher=null;
  if(targetPlatform==='Windows'){const r=await fetch(architecture==='arm64'?'/launcherarm64.exe':'/launcher64.exe',{cache:'no-store'});if(!r.ok)throw Error('Windows-Setup-Datei nicht erreichbar');launcher=new Uint8Array(await r.arrayBuffer());if(launcher[0]!==77||launcher[1]!==90)throw Error('Windows-Setup-Datei ist beschädigt')}
  if(ctx.zoneTokenMode){if(!/^mp_zone_[A-Za-z0-9_-]{30,90}$/.test(zt))throw Error('Bitte einen gültigen Zonentoken eingeben');const r=await fetch('/api/zone/enrollment',{method:'POST',headers:{Authorization:'Bearer '+zt,'Content-Type':'application/json'},body:JSON.stringify({label,platform:targetPlatform,ttl:120})});const j=await r.json();if(!r.ok)throw Error(j.error||'Registrierungscode konnte nicht erstellt werden');issued=j;document.getElementById('installZoneCredential').value=''}
  else if(ctx.live&&ctx.connected)issued=await ctx.request('/api/admin/enrollment',{label,platform:targetPlatform,ttl:120,zone_id:zoneId});
  if(issued){c=configFromForm(issued.agent_setup||ctx.connection,targetPlatform);c.enrollment_token=issued.token;c.zone_id=issued.zone_id||zoneId}
  let b,name,format;
  if(targetPlatform==='Windows'){b=buildExe(c,a,launcher);name='vigil-agent-windows-'+architecture+'.exe';format='application/octet-stream'}
  else if(target==='android'){b=enc.encode(JSON.stringify({controller:c.controller,ca_pem:c.ca_pem,enrollment_token:c.enrollment_token,pq_required:c.pq_required,dev_http:c.dev_http,preview_only:c.preview_only},null,2));name='vigil-android-profil.json';format='application/json'}
  else if(target==='macos'){b=buildMac(c,a);name='vigil-agent-macos.zip';format='application/zip'}
  else{b=await buildDeb(c,a);name='vigil-agent-'+target+'_0.24.0_all.deb';format='application/vnd.debian.binary-package'}
  let hash='Nicht verfügbar';try{if(globalThis.crypto?.subtle)hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('')}catch{}
  if(!result.isConnected)throw Error('Fenster wurde geschlossen');
  downloadURL=URL.createObjectURL(new Blob([b],{type:format}));
  result.innerHTML='<div class="install-success"><strong data-i18n="Datei ist bereit">Datei ist bereit</strong><p>'+esc(name)+' · '+Math.ceil(b.length/1024)+' KB</p><p>'+ (issued?'Registrierungscode gültig bis '+esc(VigilLocale.timeOnly(issued.expires*1000)):'Nur Vorschau – nicht registrierbar.')+'</p><a id="packageDownload" class="button primary install-result-link" href="'+esc(downloadURL)+'" download="'+esc(name)+'" data-i18n="Jetzt herunterladen">Jetzt herunterladen</a><p class="sha">SHA-256: '+esc(hash)+'</p></div>';
  if(target==='macos')result.insertAdjacentHTML('beforeend','<p class="install-muted">ZIP entpacken und im Terminal im Ordner <code>sh install.command</code> ausführen. Administratorbestätigung erforderlich.</p>');
  if(target==='android')result.insertAdjacentHTML('beforeend','<p class="install-muted">Test-APK aus GitHub Actions installieren und das Registrierungsprofil in der App importieren. Nicht für PQ-Server oder produktive Geräte.</p>');
 }catch(err){
  if(issued&&ctx.live&&ctx.connected&&!ctx.zoneTokenMode){try{await ctx.request('/api/admin/enrollment/revoke',{id:issued.id})}catch{}}
  result.innerHTML='<div class="install-error" role="alert">'+esc(err.message||'Datei konnte nicht erstellt werden')+'</div>';
 }finally{generating=false;fields.forEach(([el,disabled])=>el.disabled=disabled);btn.disabled=false;btn.textContent=original}
}
async function manage(c){
 clearDownload();ctx=c;const dlg=document.getElementById('installerDialog'),root=document.getElementById('installerDetail');root.innerHTML='<div class="dialog-head"><div><div class="eyebrow">ENROLLMENT</div><h2 data-i18n="Registrierungscodes">Registrierungscodes</h2></div><button class="icon-button" data-installer="close" aria-label="Schließen">×</button></div><p>Ein Registrierungscode wird nur einmal angezeigt. Nicht verwendete Codes können widerrufen werden.</p><div id="enrollList">Lade …</div>';if(!dlg.open)dlg.showModal();
 try{const o=await c.request('/api/admin/enrollments');const rs=o.enrollments||[];document.getElementById('enrollList').innerHTML='<div class="table-scroll"><table><thead><tr><th>Gerät / System</th><th data-i18n="Zone">Zone</th><th data-i18n="Gültig bis">Gültig bis</th><th data-i18n="Status">Status</th><th>Agent-ID</th><th></th></tr></thead><tbody>'+rs.map(r=>'<tr><td>'+esc(r.label||'Hostname')+'<small>'+esc(r.platform)+'</small></td><td>'+esc((c.zones||[]).find(z=>z.id===r.zone_id)?.name||r.zone_id||'Organisation')+'</td><td>'+esc(VigilLocale.dateTime(r.expires*1000))+'</td><td><span class="tag '+(r.status==='pending'?'good':'')+'">'+esc(({pending:'Offen',used:'Verwendet',revoked:'Widerrufen',expired:'Abgelaufen'})[r.status])+'</span></td><td>'+esc(r.agent||'–')+'</td><td>'+(r.status==='pending'?'<button class="button danger" data-enroll-revoke="'+esc(r.id)+'" data-i18n="Widerrufen">Widerrufen</button>':'')+'</td></tr>').join('')+'</tbody></table>'+(rs.length?'':'<div class="empty">Keine Tokens erstellt.</div>')+'</div>'}catch(e){document.getElementById('enrollList').textContent=e.message}
}
function init(){
 document.getElementById('installerDialog').addEventListener('cancel',ev=>{if(generating)ev.preventDefault()});
 document.getElementById('installerDialog').addEventListener('close',clearDownload);
 document.addEventListener('click',ev=>{const b=ev.target.closest('button');if(!b)return;
  if(b.dataset.installOs&&!generating){clearDownload();document.getElementById('installResult').textContent='';os=b.dataset.installOs;update();return}
  if(b.dataset.installer==='close'&&!generating){document.getElementById('installerDialog').close();return}
  if(b.dataset.installer==='pq-probe-profile'&&!generating&&ctx.live&&ctx.connected&&ctx.connection?.pq_required&&ctx.connection.ca_pem){
   clearDownload();const content=JSON.stringify({controller:controllerURL(ctx.connection.origin).origin,ca_pem:ctx.connection.ca_pem,pq_required:true},null,2);
   downloadURL=URL.createObjectURL(new Blob([content],{type:'application/json'}));
   document.getElementById('installResult').innerHTML='<div class="install-success"><strong>PQ-Testprofil bereit</strong><p>Nur Serveradresse und öffentliche CA. Kein Registrierungscode.</p><a class="button primary install-result-link" href="'+esc(downloadURL)+'" download="vigil-android-pq-testprofil.json">Jetzt herunterladen</a></div>';return
  }
  if(b.dataset.installer==='download'){generate();return}
  if(b.dataset.enrollRevoke){if(confirm('Unbenutzten Enrollment-Token widerrufen?'))ctx.request('/api/admin/enrollment/revoke',{id:b.dataset.enrollRevoke}).then(()=>manage(ctx)).catch(e=>ctx.toast(e.message))}
 });
 const changed=ev=>{if(!generating&&ev.target.id?.startsWith('install')&&ev.target.closest?.('#installerDetail')){clearDownload();const r=document.getElementById('installResult');if(r)r.textContent='';}};document.addEventListener('input',changed);document.addEventListener('change',changed);
}
return {open,manage,init,buildDeb,buildExe,buildAndroid,buildMac,controllerURL,gzipStored};
})();
