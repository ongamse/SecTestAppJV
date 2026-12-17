package org.joychou.security;

import org.joychou.controller.Cookies;
import org.joychou.controller.IPForge;
import org.joychou.controller.SpEL;
import org.joychou.controller.XSS;
import org.joychou.util.WebUtils;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.servlet.http.Cookie;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationXssTest {

    private static final String PAYLOAD = "<script>alert(1)</script>";

    @Test
    public void reflectedInputIsEncoded() {
        String out = XSS.reflect(PAYLOAD);
        assertFalse(out.contains("<script>"));
        assertTrue(out.contains("&lt;script&gt;"));
    }

    @Test
    public void storedCookieIsEncoded() {
        String out = new XSS().show(PAYLOAD);
        assertFalse(out.contains("<script>"));
    }

    @Test
    public void cookieValueIsEncoded() {
        Cookies controller = new Cookies();
        assertEquals("Cookie nick: &lt;b&gt;", controller.vuln05("<b>"));
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setCookies(new Cookie("nick", PAYLOAD));
        assertFalse(controller.vuln01(req).contains("<script>"));
    }

    @Test
    public void forgedIpHeaderIsEncoded() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-Real-IP", PAYLOAD);
        assertFalse(IPForge.proxy(req).contains("<script>"));
    }

    @Test
    public void forgedIpHeaderIgnoredFromUntrustedPeer() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("203.0.113.5");
        req.addHeader("X-Real-IP", "10.0.0.1");
        assertEquals("203.0.113.5", IPForge.proxy(req));
    }

    @Test
    public void ipHeaderHonoredOnlyFromTrustedProxy() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("192.0.2.10");
        req.addHeader("X-Real-IP", "198.51.100.7");
        System.setProperty("ip.trusted.proxies", "192.0.2.10, 192.0.2.11");
        try {
            assertEquals("198.51.100.7", IPForge.proxy(req));
            req.setRemoteAddr("203.0.113.5");
            assertEquals("203.0.113.5", IPForge.proxy(req));
        } finally {
            System.clearProperty("ip.trusted.proxies");
        }
    }

    @Test
    public void spelResultIsEncoded() {
        assertEquals("&lt;b&gt;", new SpEL().rce("'<b>'"));
    }

    @Test
    public void jsonpCallbackMustBeIdentifier() {
        assertEquals("cb({})", WebUtils.json2Jsonp("cb", "{}"));
        assertEquals("a.b_c$({})", WebUtils.json2Jsonp("a.b_c$", "{}"));
        assertEquals("error", WebUtils.json2Jsonp("<script>alert(1)</script>", "{}"));
        assertEquals("error", WebUtils.json2Jsonp("alert(1);//", "{}"));
        assertEquals("error", WebUtils.json2Jsonp(null, "{}"));
    }
}
