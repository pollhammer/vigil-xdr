package com.manpoll.agent;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

/** Opt-in local scheduler qualification only. No networking, registration, or device-wide collection. */
public final class BackgroundProbeJob extends JobService {
    static final int JOB_ID=16001;
    static final long INTERVAL=15*60*1000L;
    static final String PREFS="vigilyn-local-probe";
    static boolean schedule(Context c) {
        JobScheduler js=c.getSystemService(JobScheduler.class);
        if(js==null)return false;
        SharedPreferences p=c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        p.edit().putBoolean("enabled",true).remove("last_at").remove("heap_kib").apply();
        JobInfo info=new JobInfo.Builder(JOB_ID,new ComponentName(c,BackgroundProbeJob.class))
                .setPeriodic(INTERVAL).setPersisted(false).build();
        try {
            if(js.schedule(info)==JobScheduler.RESULT_SUCCESS)return true;
        }catch(RuntimeException ignored){}
        p.edit().clear().apply();
        return false;
    }
    static void cancel(Context c) {
        c.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().clear().apply();
        JobScheduler js=c.getSystemService(JobScheduler.class);
        if(js!=null)js.cancel(JOB_ID);
    }
    static String status(Context c) {
        JobScheduler js=c.getSystemService(JobScheduler.class);
        SharedPreferences p=c.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        if(!p.getBoolean("enabled",false)||js==null||js.getPendingJob(JOB_ID)==null)return "Lokaler Hintergrundtest aus";
        long at=p.getLong("last_at",0);
        if(at==0)return "Geplant · Android bestimmt den Ausführungszeitpunkt (frühestens etwa 15 Minuten)";
        return "Letzte lokale Probe: "+java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(at))
                +" · App-Heap: "+p.getLong("heap_kib",0)+" KiB. Keine Serverübertragung.";
    }
    @Override public boolean onStartJob(JobParameters params) {
        SharedPreferences p=getSharedPreferences(PREFS,MODE_PRIVATE);
        if(p.getBoolean("enabled",false)){
            Runtime r=Runtime.getRuntime();
            p.edit().putLong("last_at",System.currentTimeMillis()).putLong("heap_kib",(r.totalMemory()-r.freeMemory())/1024L).apply();
        }
        // Tiny local sample completed synchronously. No background network work.
        return false;
    }
    @Override public boolean onStopJob(JobParameters params){return false;}
}
