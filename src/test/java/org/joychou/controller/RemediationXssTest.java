package org.joychou.controller;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

import javax.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationXssTest {

    private static final String PAYLOAD = "<script>alert(1)</script>";
    private static final String ENCODED = "&lt;script&gt;alert(1)&lt;/script&gt;";

    @Test
    public void xssReflectAndStoredShowEncodeOutput() {
        assertEquals("&lt;script&gt;alert(1)&lt;&#x2F;script&gt;", XSS.reflect(PAYLOAD));
        assertEquals("&lt;script&gt;alert(1)&lt;&#x2F;script&gt;", new XSS().show(PAYLOAD));
        assertEquals("plain text", XSS.reflect("plain text"));
    }

    @Test
    public void cookiesEncodeNick() {
        Cookies cookies = new Cookies();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setCookies(new Cookie("nick", PAYLOAD));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln01(req));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln02(req));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln03(req));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln04(req));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln05(PAYLOAD));
        assertEquals("Cookie nick: " + ENCODED, cookies.vuln06(PAYLOAD));
        req.setCookies(new Cookie("nick", "joychou"));
        assertEquals("Cookie nick: joychou", cookies.vuln01(req));
    }

    @Test
    public void ipForgeIgnoresForgedHeader() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("10.0.0.5");
        req.addHeader("X-Real-IP", PAYLOAD);
        assertEquals("10.0.0.5", IPForge.proxy(req));
        req = new MockHttpServletRequest();
        req.setRemoteAddr("10.0.0.5");
        req.addHeader("X-Real-IP", "1.2.3.4");
        assertEquals("10.0.0.5", IPForge.proxy(req));
    }

    @Test
    public void spelEncodesResult() {
        assertEquals("&lt;b&gt;", new SpEL().rce("'<b>'"));
        assertEquals("3", new SpEL().rce("1 + 2"));
    }

    @Test
    public void fastjsonEncodesName() {
        Fastjson fastjson = new Fastjson();
        assertEquals(ENCODED, fastjson.Deserialize("{\"name\":\"" + PAYLOAD + "\"}"));
        assertEquals("bob", fastjson.Deserialize("{\"name\":\"bob\"}"));
    }

    @Test
    public void fastjsonHasNoEmbeddedPayloadMain() {
        for (java.lang.reflect.Method m : Fastjson.class.getDeclaredMethods()) {
            assertFalse("Fastjson must not embed a dev-only payload main()", "main".equals(m.getName()));
        }
    }

    @Test
    public void xxeDocumentBuilderEncodesNodeContent() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setContent("<a><b>&lt;script&gt;</b></a>".getBytes(StandardCharsets.UTF_8));
        String out = new XXE().DocumentBuilderVuln(req);
        assertEquals("b: &lt;script&gt;\n", out);
    }

    @Test
    public void jsonpCallbackIsEncoded() {
        Jsonp jsonp = new Jsonp();
        jsonp.cookieCsrfTokenRepository = new CookieCsrfTokenRepository();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setCookies(new Cookie("XSRF-TOKEN", "abc"));
        req.setParameter("fastjsonpCallback", PAYLOAD);
        String out = jsonp.getCsrfToken2(req);
        assertFalse(out, out.contains("<script>"));
        assertTrue(out, out.contains(ENCODED));
    }
}
