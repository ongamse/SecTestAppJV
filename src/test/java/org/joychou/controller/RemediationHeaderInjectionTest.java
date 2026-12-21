package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.security.SecurityUtil;
import org.junit.BeforeClass;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class RemediationHeaderInjectionTest {

    private static final String EVIL = "http://a.example/x\r\nSet-Cookie: pwn=1";

    private static void assertNoCrlf(String v) {
        assertFalse(v.contains("\r"));
        assertFalse(v.contains("\n"));
    }

    @Test
    public void cleanCrlfStripsLineBreaks() {
        assertNull(SecurityUtil.cleanCRLF(null));
        assertEquals("http://a.example/x", SecurityUtil.cleanCRLF("http://a.example/x"));
        assertEquals("ab", SecurityUtil.cleanCRLF("a\r\nb"));
    }

    @BeforeClass
    public static void loadSafeDomains() {
        new SafeDomainParser(); // populates WebConfig safe/block domains from url_safe_domain.xml
    }

    @Test
    public void locationHeaderHasNoCrlf() {
        // CRLF payload targeting an allowed host is rejected outright; no Location header is set.
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", "http://www.joychou.org/x\r\nSet-Cookie: pwn=1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertEquals(403, res.getStatus());
        assertNull(res.getHeader("Location"));

        req = new MockHttpServletRequest();
        req.setParameter("url", "http://www.joychou.org/x");
        res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertEquals("http://www.joychou.org/x", res.getHeader("Location"));
    }

    @Test
    public void setHeaderRejectsUntrustedHost() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", EVIL);
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertEquals(403, res.getStatus());
        assertNull(res.getHeader("Location"));
    }

    @Test
    public void sendRedirectRejectsUntrustedTargets() throws Exception {
        String[] bad = {"http://evil.example/", "//evil.example", "/\\evil.example", "/\t/evil.example",
                "https://www.joychou.org.evil.example/", "http://evil.example\\@www.joychou.org/",
                "javascript:alert(1)", ""};
        for (String u : bad) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setParameter("url", u);
            MockHttpServletResponse res = new MockHttpServletResponse();
            URLRedirect.sendRedirect(req, res);
            assertNull("should reject " + u, res.getRedirectedUrl());
            assertEquals(403, res.getStatus());
        }
    }

    @Test
    public void sendRedirectAllowsTrustedTargets() throws Exception {
        for (String u : new String[]{"http://www.joychou.org/a", "/urlRedirect/test"}) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setParameter("url", u);
            MockHttpServletResponse res = new MockHttpServletResponse();
            URLRedirect.sendRedirect(req, res);
            assertEquals(u, res.getRedirectedUrl());
        }
    }

    @Test
    public void redirectViewRejectsUntrustedAndAllowsTrusted() throws Exception {
        URLRedirect c = new URLRedirect();
        MockHttpServletResponse res = new MockHttpServletResponse();
        assertNull(c.redirect("http://evil.example/", res));
        assertEquals(403, res.getStatus());

        res = new MockHttpServletResponse();
        assertEquals("redirect:http://www.joychou.org/a", c.redirect("http://www.joychou.org/a", res));
        assertEquals("redirect:/urlRedirect/test", c.redirect("/urlRedirect/test", res));
    }

    @Test
    public void urlBypassDoesNotRedirectToBackslashBypass() throws Exception {
        URLWhiteList c = new URLWhiteList();
        MockHttpServletResponse res = new MockHttpServletResponse();
        c.url_bypass("http://evil.com\\@www.joychou.org/a.html", res);
        assertNull(res.getRedirectedUrl());

        res = new MockHttpServletResponse();
        c.url_bypass("http://www.joychou.org/a.html", res);
        assertEquals("http://www.joychou.org/a.html", res.getRedirectedUrl());
    }

    @Test
    public void crlfControllerHeadersHaveNoCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("test1", "a\r\nX: 1");
        req.setParameter("test2", "b\r\nY: 2");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new CRLFInjection().crlf(req, res);
        assertEquals("aX: 1", res.getHeader("test1"));
        assertEquals("bY: 2", res.getHeader("test2"));
    }

    @Test
    public void corsOriginHeaderHasNoCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("origin", "http://www.joychou.org\r\nX: 1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new Cors().vuls1(req, res);
        String h = res.getHeader("Access-Control-Allow-Origin");
        if (h != null) {
            assertNoCrlf(h);
        }
        assertNull(res.getHeader("X"));
    }
}
