package org.joychou.controller;

import org.junit.After;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class RemediationIpSpoofTest {

    @After
    public void clear() {
        System.clearProperty(IPForge.TRUSTED_PROXIES_PROP);
    }

    private static MockHttpServletRequest req(String peer, String header) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setRemoteAddr(peer);
        if (header != null) {
            r.addHeader("X-Real-IP", header);
        }
        return r;
    }

    // ---- malicious rejected ----

    @Test
    public void forgedHeaderIgnoredWhenNoTrustedProxyConfigured() {
        assertEquals("10.1.1.1", IPForge.proxy(req("10.1.1.1", "127.0.0.1")));
    }

    @Test
    public void forgedHeaderIgnoredWhenPeerIsNotTrustedProxy() {
        System.setProperty(IPForge.TRUSTED_PROXIES_PROP, "192.168.0.1");
        assertEquals("10.1.1.1", IPForge.proxy(req("10.1.1.1", "127.0.0.1")));
    }

    @Test
    public void malformedHeaderFromTrustedProxyFallsBackToPeer() {
        System.setProperty(IPForge.TRUSTED_PROXIES_PROP, "192.168.0.1");
        String out = IPForge.proxy(req("192.168.0.1", "<script>alert(1)</script>"));
        assertEquals("192.168.0.1", out);
        assertFalse(out.contains("<"));
    }

    // ---- legit works ----

    @Test
    public void headerHonoredWhenPeerIsTrustedProxy() {
        System.setProperty(IPForge.TRUSTED_PROXIES_PROP, "192.168.0.1, 192.168.0.2");
        assertEquals("1.2.3.4", IPForge.proxy(req("192.168.0.2", "1.2.3.4")));
    }

    @Test
    public void trustedProxyWithoutHeaderReturnsPeer() {
        System.setProperty(IPForge.TRUSTED_PROXIES_PROP, "192.168.0.1");
        assertEquals("192.168.0.1", IPForge.proxy(req("192.168.0.1", null)));
    }

    @Test
    public void noProxyEndpointUnchanged() {
        assertEquals("10.1.1.1", IPForge.noProxy(req("10.1.1.1", "1.2.3.4")));
    }
}
