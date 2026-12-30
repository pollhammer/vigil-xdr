package com.manpoll.agent;
import java.net.URI;
import java.util.Locale;

final class EndpointPolicy {
    private EndpointPolicy() {}
    static String origin(String input) throws Exception {
        URI u = new URI(input == null ? "" : input.trim());
        String host = u.getHost();
        int port = u.getPort();
        if (!"https".equalsIgnoreCase(u.getScheme()) || host == null || host.isEmpty()
                || u.getUserInfo() != null || u.getQuery() != null || u.getFragment() != null
                || !(u.getPath().isEmpty() || "/".equals(u.getPath()))
                || port == 0 || port > 65535)
            throw new IllegalArgumentException("Nur eine HTTPS-Serveradresse ist zulässig.");
        return new URI("https", null, host.toLowerCase(Locale.ROOT), port == 443 ? -1 : port, null, null, null).toASCIIString();
    }
    static boolean enrollment(String token) {
        return token != null && token.matches("mp_enr_[A-Za-z0-9_-]{30,90}");
    }
}
