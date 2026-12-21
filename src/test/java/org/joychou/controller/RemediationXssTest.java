package org.joychou.controller;

import org.joychou.util.WebUtils;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationXssTest {

    private static final String PAYLOAD = "<script>alert(1)</script>";
    private static final String ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;";

    @Test
    public void jsonpCallbackMustBeAnIdentifier() {
        assertEquals("error", WebUtils.json2Jsonp("alert(1);//", "{}"));
        assertEquals("error", WebUtils.json2Jsonp(PAYLOAD, "{}"));
        assertEquals("error", WebUtils.json2Jsonp(null, "{}"));
        assertEquals("cb({})", WebUtils.json2Jsonp("cb", "{}"));
        assertEquals("a.b_c$1({})", WebUtils.json2Jsonp("a.b_c$1", "{}"));
    }

    @Test
    public void fastjsonpCallbackIsValidated() {
        Jsonp jsonp = new Jsonp();
        ReflectionTestUtils.setField(jsonp, "cookieCsrfTokenRepository", new CookieCsrfTokenRepository());
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("fastjsonpCallback", "alert(1);//");
        assertEquals("error", jsonp.getCsrfToken2(req));
    }

    @Test
    public void reflectedValuesAreHtmlEscaped() {
        assertEquals(ESCAPED, XSS.reflect(PAYLOAD));

        Cookies cookies = new Cookies();
        String out = cookies.vuln05(PAYLOAD);
        assertFalse(out.contains("<script>"));
        assertTrue(out.contains(ESCAPED));
        assertEquals("Cookie nick: bob", cookies.vuln06("bob"));

        assertEquals(ESCAPED, new XSS().show(PAYLOAD));
        assertEquals("10.0.0.1", XSS.safe("10.0.0.1"));
    }

    @Test
    public void ipForwardingHeadersAreIgnored() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("10.1.2.3");
        req.addHeader("X-Real-IP", PAYLOAD);
        req.addHeader("X-Forwarded-For", "1.2.3.4");
        assertEquals("10.1.2.3", IPForge.proxy(req));
        req = new MockHttpServletRequest();
        assertEquals("127.0.0.1", IPForge.proxy(req));
    }
}
