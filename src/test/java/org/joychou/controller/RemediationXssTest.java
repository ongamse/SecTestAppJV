package org.joychou.controller;

import org.joychou.util.WebUtils;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.servlet.http.Cookie;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationXssTest {

    private static final String PAYLOAD = "<script>alert(1)</script>";
    private static final String ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;";

    private static void assertNoMarkup(String out) {
        assertFalse(out, out.contains("<"));
        assertFalse(out, out.contains(">"));
    }

    // ---- WebUtils helpers ----

    @Test
    public void htmlEscapeEncodesMarkupAndKeepsPlainText() {
        assertEquals(ESCAPED, WebUtils.htmlEscape(PAYLOAD));
        assertEquals("a&amp;b &quot;q&quot; &#39;s&#39;", WebUtils.htmlEscape("a&b \"q\" 's'"));
        assertEquals("10.0.0.1", WebUtils.htmlEscape("10.0.0.1"));
        assertNull(WebUtils.htmlEscape(null));
    }

    @Test
    public void jsonpCallbackMustBeAnIdentifier() {
        String[] bad = {null, "", "<script>alert(1)</script>", "a;alert(1)", "a(1)//", "a b", "1abc",
                "cb\"+alert(1)+\"", "a.", ".a", "a..b"};
        for (String cb : bad) {
            assertFalse("must be rejected: " + cb, WebUtils.isValidJsonpCallback(cb));
            assertEquals("error", WebUtils.json2Jsonp(cb, "{}"));
        }
        String[] good = {"test", "jQuery123_456", "$cb", "ns.cb", "_cb"};
        for (String cb : good) {
            assertTrue("must be accepted: " + cb, WebUtils.isValidJsonpCallback(cb));
        }
    }

    @Test
    public void jsonpStillWrapsJsonWithCallback() {
        assertEquals("test({\"Username\":\"joychou\"})", WebUtils.json2Jsonp("test", "{\"Username\":\"joychou\"}"));
    }

    @Test
    public void jsonpBodyCannotBreakOutOfScriptContext() {
        String out = WebUtils.json2Jsonp("cb", "{\"Username\":\"</script><img src=x onerror=alert(1)>\"}");
        assertNoMarkup(out.substring("cb(".length()));
        assertTrue(out, out.startsWith("cb("));
    }

    // ---- IPForge ----

    @Test
    public void ipProxyEncodesForgedHeader() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-Real-IP", PAYLOAD);
        assertEquals(ESCAPED, IPForge.proxy(req));
    }

    @Test
    public void ipProxyStillReturnsRealIpAndRemoteAddr() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-Real-IP", "1.2.3.4");
        assertEquals("1.2.3.4", IPForge.proxy(req));

        MockHttpServletRequest req2 = new MockHttpServletRequest();
        req2.setRemoteAddr("10.1.1.1");
        assertEquals("10.1.1.1", IPForge.proxy(req2));
    }

    // ---- XSS controller ----

    @Test
    public void reflectAndStoredShowEncodeInput() {
        assertNoMarkup(XSS.reflect(PAYLOAD));
        assertNoMarkup(new XSS().show(PAYLOAD));
    }

    @Test
    public void reflectStillReturnsPlainText() {
        assertEquals("hello world", XSS.reflect("hello world"));
    }

    // ---- Cookies ----

    @Test
    public void cookieEndpointsEncodeNick() {
        Cookies c = new Cookies();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setCookies(new Cookie("nick", PAYLOAD));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln01(req));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln02(req));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln03(req));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln04(req));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln05(PAYLOAD));
        assertEquals("Cookie nick: " + ESCAPED, c.vuln06(PAYLOAD));
    }

    @Test
    public void cookieEndpointsStillEchoPlainNick() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setCookies(new Cookie("nick", "joychou"));
        assertEquals("Cookie nick: joychou", new Cookies().vuln03(req));
    }

    // ---- Fastjson / SpEL / Rce ----

    @Test
    public void fastjsonEchoEncodesName() {
        Fastjson f = new Fastjson();
        assertEquals(ESCAPED, f.Deserialize("{\"name\":\"" + PAYLOAD + "\"}"));
        assertEquals("joychou", f.Deserialize("{\"name\":\"joychou\"}"));
    }

    @Test
    public void spelResultIsEncoded() {
        SpEL spel = new SpEL();
        assertEquals(ESCAPED, spel.rce("'" + PAYLOAD + "'"));
        assertEquals("2", spel.rce("1+1"));
    }

    @Test
    public void rceErrorOutputIsEncoded() {
        // command output is encoded too; plain output is unchanged
        assertEquals("hello", new Rce().CommandExec("echo hello"));
        assertNoMarkup(new Rce().CommandExec("echo a"));
    }

    // ---- WebSockets ----

    @Test
    public void websocketMessagesEncodePath() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("path", PAYLOAD);
        assertNoMarkup(new WebSockets().cmdInject(req));
        assertNoMarkup(new WebSockets().proxyInject(req));
        assertEquals("path is null", new WebSockets().cmdInject(new MockHttpServletRequest()));
    }
}
