package com.manpoll.agent;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Build;
import android.content.Intent;
import android.content.SharedPreferences;
import android.text.InputType;
import android.util.Base64;
import android.widget.*;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.concurrent.*;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Compatibility test client: foreground enrollment and heartbeat only, no PQ or response actions. */
public class MainActivity extends Activity {
    private static final int PICK_PROFILE=11,PICK_PQ_PROFILE=12;
    private static final String KEY_ALIAS="vigilyn.agent.credential";
    EditText endpoint,enrollment; TextView status,caStatus,backgroundStatus; Button start,stop,importProfile,reset,probe;
    SharedPreferences prefs;
    volatile int generation=0;
    ScheduledExecutorService executor;
    String caPem="";

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        prefs=getSharedPreferences("manpoll-private",MODE_PRIVATE);
        ScrollView scroll=new ScrollView(this);
        scroll.setOnApplyWindowInsetsListener((view,insets)->{
            if(Build.VERSION.SDK_INT>=30){
                android.graphics.Insets bars=insets.getInsets(android.view.WindowInsets.Type.systemBars());
                view.setPadding(bars.left,bars.top,bars.right,bars.bottom);
            }else view.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
            return insets;
        });

        LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);
        int p=(int)(18*getResources().getDisplayMetrics().density);l.setPadding(p,p,p,p);
        TextView title=new TextView(this);title.setText("Vigilyn Agent");title.setTextSize(25);l.addView(title);
        TextView info=new TextView(this);info.setText("KOMPATIBILITÄTS-TEST · Registrierung ohne PQ-TLS\nNur autorisierte HTTPS-Testserver. Registrierung und Heartbeat im Vordergrund; keine Isolation, Virensuche oder Geräteverwaltung.");l.addView(info);
        probe=new Button(this);probe.setText(PqProbe.AVAILABLE?"PQ-TLS-Verbindung prüfen (ohne Registrierung)":"PQ-Probe in separater ARM64-Test-APK");probe.setEnabled(PqProbe.AVAILABLE);l.addView(probe);
        probe.setOnClickListener(v->{Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.setType("application/json");i.addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(i,PICK_PQ_PROFILE);});
        TextView bgInfo=new TextView(this);bgInfo.setText("Lokaler Hintergrundtest (optional): erfasst nur App-Speicher und Zeitpunkt. Kein Netzwerk, keine Geräteüberwachung.");l.addView(bgInfo);
        backgroundStatus=new TextView(this);l.addView(backgroundStatus);backgroundStatus.setText(BackgroundProbeJob.status(this));
        Button bgStart=new Button(this);bgStart.setText("Lokalen Hintergrundtest planen");l.addView(bgStart);
        Button bgStop=new Button(this);bgStop.setText("Hintergrundtest beenden");l.addView(bgStop);
        Button bgRefresh=new Button(this);bgRefresh.setText("Hintergrundstatus aktualisieren");l.addView(bgRefresh);
        bgStart.setOnClickListener(v->{boolean ok=BackgroundProbeJob.schedule(this);backgroundStatus.setText(ok?BackgroundProbeJob.status(this):"Android hat den Auftrag nicht angenommen.");});
        bgStop.setOnClickListener(v->{BackgroundProbeJob.cancel(this);backgroundStatus.setText(BackgroundProbeJob.status(this));});
        bgRefresh.setOnClickListener(v->backgroundStatus.setText(BackgroundProbeJob.status(this)));
        importProfile=new Button(this);importProfile.setText("Registrierungsprofil importieren");l.addView(importProfile);
        endpoint=new EditText(this);endpoint.setHint("https://controller.example");endpoint.setSingleLine(true);endpoint.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);l.addView(endpoint);
        enrollment=new EditText(this);enrollment.setHint("Einmaliger Enrollment-Token");enrollment.setSingleLine(true);enrollment.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);l.addView(enrollment);
        caStatus=new TextView(this);l.addView(caStatus);
        status=new TextView(this);status.setText("Nicht verbunden");l.addView(status);
        start=new Button(this);start.setText("Registrieren und verbinden");l.addView(start);
        stop=new Button(this);stop.setText("Heartbeat stoppen");l.addView(stop);
        reset=new Button(this);reset.setText("Lokale Registrierung zurücksetzen");l.addView(reset);
        endpoint.setText(prefs.getString("controller",""));caPem=prefs.getString("ca_pem","");
        // Old development packages may have used plaintext preferences. Do not retain them.
        if(prefs.contains("token"))prefs.edit().remove("token").remove("agent_id").apply();
        try(InputStream in=getAssets().open("bootstrap.json")){
            if(!prefs.contains("agent_id"))applyProfile(new JSONObject(read(in)));
        }catch(Exception ignored){}
        updateCA();
        importProfile.setOnClickListener(v->{Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.setType("application/json");i.addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(i,PICK_PROFILE);});
        reset.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Lokale Registrierung zurücksetzen?").setMessage("Der Server-Eintrag bleibt bestehen. Für die erneute Registrierung ist ein neuer Einmal-Code notwendig.").setNegativeButton("Abbrechen",null).setPositiveButton("Zurücksetzen",(d,w)->{
            stop();BackgroundProbeJob.cancel(this);backgroundStatus.setText(BackgroundProbeJob.status(this));prefs.edit().clear().apply();caPem="";endpoint.setText("");enrollment.setText("");updateCA();message("Lokale Registrierung entfernt.");
        }).show());
        start.setOnClickListener(v->connect());stop.setOnClickListener(v->{stop();message("Heartbeat gestoppt");});scroll.addView(l);setContentView(scroll);
    }
    static String read(InputStream in)throws IOException {
        ByteArrayOutputStream o=new ByteArrayOutputStream();byte[] b=new byte[4096];int n;
        while((n=in.read(b))!=-1){if(o.size()+n>100000)throw new IOException("Datei zu groß");o.write(b,0,n);}
        return o.toString("UTF-8");
    }
    void applyProfile(JSONObject j)throws Exception {
        if(j.optBoolean("pq_required")||j.optBoolean("preview_only")||j.optBoolean("dev_http"))throw new IOException("Dieses Profil benötigt einen PQ-Controller oder ist nur eine Demo. Dieses Test-APK unterstützt beides nicht.");
        if(prefs.contains("agent_id"))throw new IOException("Vor einem neuen Profil lokale Registrierung zurücksetzen.");
        String u=EndpointPolicy.origin(j.getString("controller"));String t=j.getString("enrollment_token");
        if(!EndpointPolicy.enrollment(t))throw new IOException("Ungültiger Einmal-Code");
        String c=j.isNull("ca_pem")?"":j.optString("ca_pem","");
        if(!c.isEmpty())publicCA(c);
        caPem=c;endpoint.setText(u);enrollment.setText(t);updateCA();message("Profil geladen. Serveradresse und CA-Fingerabdruck prüfen.");
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==PICK_PQ_PROFILE&&result==RESULT_OK&&data!=null&&data.getData()!=null){
            try(InputStream in=getContentResolver().openInputStream(data.getData())){
                if(in==null)throw new IOException("Datei nicht lesbar");
                // The profile is used only for the public CA and authorized origin; no enrollment token is read, retained or sent.
                JSONObject j=new JSONObject(read(in));String origin=EndpointPolicy.origin(j.getString("controller"));String ca=j.getString("ca_pem");
                if(!j.optBoolean("pq_required")||j.optBoolean("preview_only")||j.optBoolean("dev_http"))throw new IOException("Echtes PQ-Testprofil erforderlich");
                String fp=PqProbe.fingerprint(ca);
                new AlertDialog.Builder(this).setTitle("PQ-TLS prüfen?").setMessage(origin+"\nCA SHA-256: "+fp+"\nNur autorisierten Server prüfen. Keine Registrierung oder Datenübertragung.")
                    .setNegativeButton("Abbrechen",null).setPositiveButton("Prüfen",(d,w)->{
                        probe.setEnabled(false);message("PQ-TLS-Prüfung läuft …");
                        new Thread(()->{
                            String msg;
                            try{msg=PqProbe.status(PqProbe.run(origin,ca));}
                            catch(Exception|LinkageError e){msg="PQ-Verbindung fehlgeschlagen. Netzwerk und native Bibliothek prüfen.";}
                            final String text=msg;runOnUiThread(()->{if(!isFinishing()&&!isDestroyed()){status.setText(text);probe.setEnabled(true);}});
                        },"vigilyn-pq-probe").start();
                    }).show();
            }catch(Exception e){message("PQ-Testprofil ungültig: "+e.getMessage());}
            return;
        }
        if(request==PICK_PROFILE&&result==RESULT_OK&&data!=null&&data.getData()!=null){
            try(InputStream in=getContentResolver().openInputStream(data.getData())){if(in==null)throw new IOException("Datei nicht lesbar");applyProfile(new JSONObject(read(in)));}
            catch(Exception e){message("Profil nicht angenommen: "+e.getMessage());}
        }
    }
    static X509Certificate publicCA(String pem)throws Exception {
        if(pem.length()>60000||!pem.contains("-----BEGIN CERTIFICATE-----")||pem.contains("PRIVATE KEY"))throw new IOException("Nur öffentliches CA-Zertifikat erforderlich");
        Certificate c=CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        X509Certificate x=(X509Certificate)c;
        if(x.getBasicConstraints()<0)throw new IOException("Kein CA-Zertifikat");
        x.checkValidity();return x;
    }
    void updateCA(){
        try{
            if(caPem.isEmpty()){caStatus.setText("Vertrauen: Android-System-CAs (kein eigenes CA-Profil)");return;}
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(publicCA(caPem).getEncoded());
            StringBuilder fp=new StringBuilder();for(byte b:digest){if(fp.length()>0)fp.append(':');fp.append(String.format(java.util.Locale.ROOT,"%02X",b&255));}
            caStatus.setText("Importierte öffentliche CA · SHA-256\n"+fp);
        }catch(Exception e){caStatus.setText("Ungültiges CA-Profil");}
    }
    static SSLContext customTrust(String pem)throws Exception {
        if(pem.isEmpty())return null;
        KeyStore ks=KeyStore.getInstance(KeyStore.getDefaultType());ks.load(null,null);ks.setCertificateEntry("vigilyn",publicCA(pem));
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(ks);
        SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(null,tm.getTrustManagers(),new SecureRandom());return ssl;
    }
    static SecretKey credentialKey()throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(!ks.containsAlias(KEY_ALIAS)){
            KeyGenerator gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            gen.generateKey();
        }
        return (SecretKey)ks.getKey(KEY_ALIAS,null);
    }
    static String seal(String token)throws Exception {
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,credentialKey());
        return Base64.encodeToString(c.getIV(),Base64.NO_WRAP)+"."+Base64.encodeToString(c.doFinal(token.getBytes(StandardCharsets.UTF_8)),Base64.NO_WRAP);
    }
    static String unseal(String value)throws Exception {
        String[] parts=value.split("\\.",-1);if(parts.length!=2)throw new IOException("Lokale Registrierung ungültig");
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,credentialKey(),new GCMParameterSpec(128,Base64.decode(parts[0],Base64.NO_WRAP)));
        return new String(c.doFinal(Base64.decode(parts[1],Base64.NO_WRAP)),StandardCharsets.UTF_8);
    }
    void message(String s){runOnUiThread(()->status.setText(s));}
    static JSONObject post(String base,String path,String token,String id,JSONObject body,SSLContext ssl)throws Exception {
        if(!"/api/agent/enroll".equals(path)&&!"/api/agent/poll".equals(path))throw new IllegalArgumentException("Unzulässige Route");
        HttpsURLConnection c=(HttpsURLConnection)new URL(EndpointPolicy.origin(base)+path).openConnection();
        if(ssl!=null)c.setSSLSocketFactory(ssl.getSocketFactory()); // default hostname verification retained
        c.setInstanceFollowRedirects(false);c.setConnectTimeout(10000);c.setReadTimeout(10000);c.setRequestMethod("POST");c.setDoOutput(true);
        c.setRequestProperty("Authorization","Bearer "+token);c.setRequestProperty("Content-Type","application/json");
        if(id!=null)c.setRequestProperty("X-Agent-ID",id);
        try{
            byte[] bytes=body.toString().getBytes(StandardCharsets.UTF_8);c.setFixedLengthStreamingMode(bytes.length);
            try(OutputStream out=c.getOutputStream()){out.write(bytes);}
            if(c.getResponseCode()!=200)throw new IOException("Controller HTTP "+c.getResponseCode());
            try(InputStream in=c.getInputStream()){return new JSONObject(read(in));}
        }finally{c.disconnect();}
    }
    void connect(){
        if(executor!=null)return;
        final String url,t=enrollment.getText().toString().trim(),pem=caPem;
        try{url=EndpointPolicy.origin(endpoint.getText().toString());if(!prefs.contains("agent_id")&&!EndpointPolicy.enrollment(t))throw new IOException("Gültigen Einmal-Code eingeben.");}
        catch(Exception e){message(e.getMessage());return;}
        final int run=++generation;final ScheduledExecutorService worker=Executors.newSingleThreadScheduledExecutor();executor=worker;
        start.setEnabled(false);endpoint.setEnabled(false);enrollment.setEnabled(false);importProfile.setEnabled(false);
        worker.execute(()->{try{
            final SSLContext ssl=customTrust(pem);
            String id=prefs.getString("agent_id",null),sealed=prefs.getString("credential",null),key;
            if(id==null||sealed==null){
                JSONObject res=post(url,"/api/agent/enroll",t,null,new JSONObject().put("platform","Android").put("hostname",Build.MODEL),ssl);
                id=res.getString("agent_id");key=res.getString("token");
                if(id.isEmpty()||key.length()<32)throw new IOException("Ungültige Registrierung");
                if(generation!=run)return;
                if(!prefs.edit().putString("agent_id",id).putString("credential",seal(key)).putString("controller",url).putString("ca_pem",pem).commit())throw new IOException("Lokales Speichern fehlgeschlagen");
                runOnUiThread(()->enrollment.setText(""));
            }else{
                if(!url.equals(prefs.getString("controller",""))||!pem.equals(prefs.getString("ca_pem","")))throw new IOException("Controllerwechsel erfordert lokales Zurücksetzen.");
                key=unseal(sealed);
            }
            final String aid=id,secret=key;
            if(generation!=run)return;
            worker.scheduleWithFixedDelay(()->{
                if(generation!=run)return;
                try{post(url,"/api/agent/poll",secret,aid,new JSONObject().put("platform","Android").put("mode","dry_run").put("auto_local",false).put("isolation","normal").put("agent_version",getPackageManager().getPackageInfo(getPackageName(),0).versionName),ssl);if(generation==run)message("Verbunden · "+aid);}
                catch(Exception e){if(generation==run)message("Heartbeat fehlgeschlagen; erneuter Versuch");}
            },0,15,TimeUnit.SECONDS);
        }catch(Exception e){if(generation==run)runOnUiThread(()->{if(generation==run){stop();message("Verbindung fehlgeschlagen. Serveradresse, HTTPS-Vertrauen und Einmal-Code prüfen; PQ-Server sind nicht kompatibel.");}});}});
    }
    void stop(){
        generation++;if(executor!=null){executor.shutdownNow();executor=null;}
        start.setEnabled(true);endpoint.setEnabled(true);enrollment.setEnabled(true);importProfile.setEnabled(true);
    }
    @Override protected void onResume(){super.onResume();if(backgroundStatus!=null)backgroundStatus.setText(BackgroundProbeJob.status(this));}
    @Override protected void onStop(){super.onStop();stop();}
}
