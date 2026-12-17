package org.joychou.controller;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.Assert.assertEquals;

public class RemediationIpSpoofTest {

    @Test
    public void proxyIgnoresSpoofedForwardingHeaders() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("192.0.2.10");
        req.addHeader("X-Real-IP", "127.0.0.1");
        req.addHeader("X-Forwarded-For", "127.0.0.1");
        assertEquals("192.0.2.10", IPForge.proxy(req));
    }

    @Test
    public void proxyReturnsRemoteAddrWithoutHeaders() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("192.0.2.10");
        assertEquals("192.0.2.10", IPForge.proxy(req));
        assertEquals("192.0.2.10", IPForge.noProxy(req));
    }
}
