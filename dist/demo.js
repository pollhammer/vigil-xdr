'use strict';
window.ManPollDemo=(()=>{
const KEY='manpoll-demo-v06', encoder=new TextEncoder();
let state, persistent=true;
const fresh=()=>({owner:null,themeDefaultV8:true,wipes:[],wipePolicy:"dual",appearance:{global_theme:'dark',forced:false},zones:null,users:[],grants:[],assets:null});
try{const raw=localStorage.getItem(KEY);state=raw?JSON.parse(raw):fresh();if(!state||!Array.isArray(state.users)||!Array.isArray(state.grants))state=fresh()}catch{state=fresh();persistent=false}
if(!state.themeDefaultV8){state.appearance={global_theme:'dark',forced:false};state.themeDefaultV8=true}if(!Array.isArray(state.wipes))state.wipes=[];if(!['dual','single'].includes(state.wipePolicy))state.wipePolicy='dual';
function save(){try{localStorage.setItem(KEY,JSON.stringify(state))}catch{persistent=false}}
save();
function validLogin(v){v=String(v||'').trim().toLowerCase();if(!/^[a-z0-9._-]{3,48}$/.test(v))throw Error('Anmeldename: 3–48 Zeichen (a-z, Zahlen, Punkt, Bindestrich, Unterstrich)');return v}
function validPassword(v){if(typeof v!=='string'||Array.from(v).length<15||Array.from(v).length>128||!v.trim())throw Error('Das Demo-Kennwort muss 15–128 Zeichen enthalten');return v}
function account(id){return id==='owner'?state.owner:state.users.find(u=>u.id===id)}
function find(login){return [state.owner,...state.users].find(u=>u&&u.username===login)}
function random(n=24){return Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,'0')).join('')}
async function hash(password,salt){
 if(!crypto?.subtle)throw Error('Der Browser unterstützt die Kennwortprüfung nicht. Öffne Vigilyn über HTTPS.');
 const key=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
 const value=await crypto.subtle.deriveBits({name:'PBKDF2',salt:encoder.encode(salt),iterations:310000,hash:'SHA-256'},key,256);
 return Array.from(new Uint8Array(value),x=>x.toString(16).padStart(2,'0')).join('')
}
async function setPassword(u,pw,temporary=false){validPassword(pw);const salt=random(16),digest=await hash(pw,salt);Object.assign(u,{salt,digest,password_set:1,must_change:temporary?1:0,temp_until:temporary?Math.floor(Date.now()/1000)+86400:0});save()}
async function setup(login,pw){
 if(state.owner)throw Error('Die Demo wurde bereits eingerichtet');
 login=validLogin(login);if(find(login))throw Error('Anmeldename bereits vergeben');const u={id:'owner',name:'Administrator',username:login,active:1,theme:'default'};await setPassword(u,pw);state.owner=u;save()
}
let failures=0,blockedUntil=0;
async function login(username,pw){
 if(Date.now()<blockedUntil)throw Error('Zu viele Versuche. Bitte warte eine Minute.');
 const name=String(username||'').trim().toLowerCase(),u=find(name);
 const calculated=await hash(typeof pw==='string'&&pw.length<=512?pw:'',u?.salt||'manpoll-demo-unknown');
 if(!u||!u.active||!u.digest||calculated!==u.digest||(u.must_change&&u.temp_until<=Date.now()/1000)){if(++failures>=5){blockedUntil=Date.now()+60000;failures=0}throw Error('Anmeldename oder Kennwort stimmt nicht.')}
 failures=0;return u
}
async function create(name,login){login=validLogin(login);if(find(login))throw Error('Anmeldename bereits vergeben');const u={id:'demo-u-'+random(8),name,username:login,active:1,theme:'default'},temp=random(20);await setPassword(u,temp,true);state.users.push(u);save();return {user:u,user_id:u.id,username:login,temporary_password:temp,expires:u.temp_until}}
async function reset(id,login){const u=account(id);if(!u?.active||id==='owner')throw Error('Konto nicht verfügbar');login=validLogin(login);if(find(login)&&find(login)!==u)throw Error('Anmeldename bereits vergeben');u.username=login;const temp=random(20);await setPassword(u,temp,true);return {username:u.username,temporary_password:temp,expires:u.temp_until}}
async function change(id,old,pw){const u=account(id);if(!u||!u.active||await hash(old,u.salt)!==u.digest)throw Error('Aktuelles Kennwort stimmt nicht');if(old===pw)throw Error('Bitte verwende ein anderes Kennwort');await setPassword(u,pw)}
function appearance(id){return {...state.appearance,personal_theme:account(id)?.theme||'default'}}
function setTheme(id,kind,theme,forced=false){
 const u=account(id);if(!u?.active)throw Error('Anmeldung erforderlich');
 if(kind==='global'){if(id!=='owner'||!['light','dark','system'].includes(theme))throw Error('Nur Hauptadministrator');state.appearance={global_theme:theme,forced:!!forced}}
 else{if(!['default','light','dark','system'].includes(theme))throw Error('Ungültiges Design');u.theme=theme}save();return appearance(id)
}
return {state,save,account,setup,login,create,reset,change,appearance,setTheme,isPersistent:()=>persistent}
})();
