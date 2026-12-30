package com.manpoll.agent;

import android.os.ParcelFileDescriptor;
import android.util.Base64;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.security.MessageDigest;
import java.util.Locale;

/** Explicitly initiated TLS-only qualification probe. Never sends credentials or HTTP. */
final class PqProbe {
    static final boolean AVAILABLE;
    static {
        boolean loaded;
        try { System.loadLibrary("vigilyn_pq_probe"); loaded=true; }
        catch(UnsatisfiedLinkError|SecurityException e){ loaded=false; }
        AVAILABLE=loaded;
    }
    private PqProbe(){}
    private static native int handshake(int fd,String host,String pem);
    static String fingerprint(String pem)throws Exception{
        if(pem==null||pem.length()>60000||pem.contains("PRIVATE KEY")||
           !pem.trim().matches("(?s)-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\r\\n]+-----END CERTIFICATE-----"))
            throw new IllegalArgumentException("Genau ein öffentliches CA-Zertifikat erforderlich");
        String base64=pem.trim().replace("-----BEGIN CERTIFICATE-----","").replace("-----END CERTIFICATE-----","");
        byte[] der=Base64.decode(base64,Base64.DEFAULT);
        byte[] digest=MessageDigest.getInstance("SHA-256").digest(der);
        StringBuilder out=new StringBuilder();for(byte b:digest){if(out.length()>0)out.append(':');out.append(String.format(Locale.ROOT,"%02X",b&255));}
        return out.toString();
    }
    static int run(String origin,String pem)throws Exception{
        if(!AVAILABLE)throw new IllegalStateException("Diese APK enthält keine native PQ-Prüfbibliothek");
        fingerprint(pem);
        URI u=new URI(EndpointPolicy.origin(origin));String host=u.getHost();
        if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
        int port=u.getPort()<0?443:u.getPort();
        try(Socket socket=new Socket()){
            socket.connect(new InetSocketAddress(host,port),10000);
            try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromSocket(socket)){
                return handshake(fd.getFd(),host,pem);
            }
        }
    }
    static String status(int result){
        switch(result){
            case 0:return "PQ-TLS erfolgreich: TLS 1.3, X25519MLKEM768 und ML-DSA-65-Zertifikat verifiziert. Keine Registrierung.";
            case 2:return "Native PQ-Bibliothek nicht kompatibel.";
            case 3:return "CA oder Hostname ungültig.";
            case 4:return "Zeitüberschreitung der TLS-Prüfung.";
            case 5:return "TLS-Handshake abgelehnt: CA, Name, Zertifikat oder hybride Gruppe prüfen.";
            case 6:return "TLS-Parameter entsprechen nicht der strikten PQ-Richtlinie.";
            default:return "PQ-Verbindungsprüfung fehlgeschlagen.";
        }
    }
}
