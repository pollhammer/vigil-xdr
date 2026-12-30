package com.manpoll.agent;
import org.junit.Test;
import static org.junit.Assert.*;
public class EndpointPolicyTest {
    @Test public void acceptsOnlyHttpsOrigin() throws Exception {
        assertEquals("https://xdr.example:9444",EndpointPolicy.origin("HTTPS://XDR.EXAMPLE:9444/"));
        assertEquals("https://xdr.example",EndpointPolicy.origin("https://xdr.example:443/"));
        for(String invalid:new String[]{"http://xdr.example","https://u:p@xdr.example","https://xdr.example/path","https://xdr.example?token=bad","https://xdr.example#x","https://xdr.example:0","https://xdr.example:65536","https://","file:///tmp/x"}){
            try {EndpointPolicy.origin(invalid);fail(invalid);} catch(IllegalArgumentException|java.net.URISyntaxException expected){}
        }
    }
    @Test public void acceptsOnlyEnrollmentTokenShape(){
        assertFalse(EndpointPolicy.enrollment("admin-secret"));
        assertFalse(EndpointPolicy.enrollment("mp_enr_bad"));
        assertTrue(EndpointPolicy.enrollment("mp_enr_abcdefghijklmnopqrstuvwxyz1234567890"));
    }
}
