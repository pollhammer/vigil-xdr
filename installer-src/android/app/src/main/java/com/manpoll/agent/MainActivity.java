package com.manpoll.agent;
import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.content.SharedPreferences;
import android.widget.*;
import android.text.InputType;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;

/** Foreground enrollment/heartbeat prototype. No device management or remote commands. */
public class MainActivity extends Activity {
    EditText endpoint, enrollment; TextView status; Button start, stop; ScheduledExecutorService executor;
    SharedPreferences prefs;
    volatile boolean session=false;
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        prefs=getSharedPreferences("manpoll-private", MODE_PRIVATE);
        LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);l.setPadding(35,35,35,35);
        TextView title=new TextView(this);title.setText("ManPoll Agent • Android");title.setTextSize(24);l.addView(title);
        TextView info=new TextView(this);info.setText("Nur autorisierte Geräte. HTTPS-Enrollment und Heartbeat, solange diese App geöffnet ist. Keine Isolation.");l.addView(info);
        endpoint=new EditText(this);endpoint.setHint("https://controller.example");endpoint.setInputType(InputType.TYPE_TEXT_VARIATION_URI);l.addView(endpoint);
        enrollment=new EditText(this);enrollment.setHint("Einmaliger Enrollment-Token");enrollment.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);l.addView(enrollment);
        status=new TextView(this);status.setText("Nicht verbunden");l.addView(status);
        start=new Button(this);start.setText("Registrieren und verbinden");l.addView(start);
        stop=new Button(this);stop.setText("Heartbeat stoppen");l.addView(stop);
        try(InputStream s=getAssets().open("bootstrap.json")){ByteArrayOutputStream o=new ByteArrayOutputStream();byte[] buf=new byte[4096];int n;while((n=s.read(buf))!=-1){if(o.size()+n>100000)throw new IOException("Bootstrap too large");o.write(buf,0,n);}JSONObject c=new JSONObject(o.toString("UTF-8"));endpoint.setText(prefs.getString("controller",c.optString("controller","")));enrollment.setText(c.optString("enrollment_token",""));}catch(Exception ignored){}
        start.setOnClickListener(v->connect());stop.setOnClickListener(v->stop());setContentView(l);
    }
    void message(String s){runOnUiThread(()->status.setText(s));}
    JSONObject post(String base,String path,String token,String id,JSONObject body)throws Exception {
        URI uri=new URI(base);
        if(!"https".equals(uri.getScheme())||uri.getHost()==null||uri.getUserInfo()!=null||uri.getQuery()!=null||uri.getFragment()!=null|| !(uri.getPath().isEmpty()||uri.getPath().equals("/")))throw new Exception("Nur HTTPS-Controller-Origin erlaubt");
        HttpsURLConnection c=(HttpsURLConnection)new URL(base.replaceAll("/$","")+path).openConnection();
        c.setInstanceFollowRedirects(false);c.setConnectTimeout(10000);c.setReadTimeout(10000);c.setRequestMethod("POST");c.setDoOutput(true);c.setRequestProperty("Authorization","Bearer "+token);c.setRequestProperty("Content-Type","application/json");
        if(id!=null)c.setRequestProperty("X-Agent-ID",id);
        try{try(OutputStream out=c.getOutputStream()){out.write(body.toString().getBytes(StandardCharsets.UTF_8));}if(c.getResponseCode()!=200)throw new IOException("Controller HTTP "+c.getResponseCode());try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(out.size()+n>100000)throw new IOException("Response too large");out.write(buf,0,n);}return new JSONObject(out.toString("UTF-8"));}}
        finally{c.disconnect();}
    }
    void connect(){
        if(session)return;final String url=endpoint.getText().toString().trim();final String t=enrollment.getText().toString().trim();
        session=true;executor=Executors.newSingleThreadScheduledExecutor();start.setEnabled(false);
        executor.execute(()->{try{
            String id=prefs.getString("agent_id",null),key=prefs.getString("token",null);
            if(id==null||key==null){JSONObject body=new JSONObject().put("platform","Android").put("hostname",Build.MODEL);JSONObject result=post(url,"/api/agent/enroll",t,null,body);
                id=result.getString("agent_id");key=result.getString("token");if(id.isEmpty()||key.length()<32)throw new IOException("Ungültige Registrierung");
                if(!prefs.edit().putString("agent_id",id).putString("token",key).putString("controller",url).commit())throw new IOException("Lokales Speichern fehlgeschlagen");runOnUiThread(()->enrollment.setText(""));
            }else if(!url.equals(prefs.getString("controller","")))throw new IOException("Controllerwechsel erfordert lokale App-Zurücksetzung und neues Enrollment");
            final String aid=id,secret=key;
            if(!session)return;executor.scheduleWithFixedDelay(()->{try{post(url,"/api/agent/poll",secret,aid,new JSONObject().put("platform","Android").put("mode","dry_run").put("auto_local",false).put("isolation","normal"));message("Verbunden • "+aid);}catch(Exception e){message("Heartbeat fehlgeschlagen; erneuter Versuch");}},0,15,TimeUnit.SECONDS);
        }catch(Exception e){message("Enrollment fehlgeschlagen: "+e.getMessage());runOnUiThread(()->stop());}});
    }
    void stop(){session=false;if(executor!=null){executor.shutdownNow();executor=null;}start.setEnabled(true);}
    @Override protected void onStop(){super.onStop();stop();}
}
