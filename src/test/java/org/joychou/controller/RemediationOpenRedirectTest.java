package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.security.SecurityUtil;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

public class RemediationOpenRedirectTest {

    @Before
    public void loadAllowlist() {
        // Populates WebConfig safe/block domains from url/url_safe_domain.xml.
        new SafeDomainParser();
    }

    private static MockHttpServletRequest requestWithUrl(String url) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", url);
        return request;
    }

    @Test
    public void checkUrlRejectsBypassVariants() {
        assertNull(SecurityUtil.checkURL("http://evil.com\\@www.joychou.org/a.html"));
        assertNull(SecurityUtil.checkURL("http://evil.com\\www.joychou.org/a.html"));
        assertNull(SecurityUtil.checkURL("http://evil.com%5c@www.joychou.org/a.html"));
        assertNull(SecurityUtil.checkURL("http://www.joychou.org@evil.com/"));
        assertNull(SecurityUtil.checkURL("http://evil.com@www.joychou.org/"));
        assertNull(SecurityUtil.checkURL("http://aaajoychou.org/"));
        assertNull(SecurityUtil.checkURL("http://www.joychou.org.evil.com/"));
        assertNull(SecurityUtil.checkURL("//evil.com/"));
        assertNull(SecurityUtil.checkURL("javascript:alert(1)"));
        assertNull(SecurityUtil.checkURL("http://www.joychou.org\r\nSet-Cookie: a=b"));
    }

    @Test
    public void checkUrlKeepsLegitimateUrls() {
        assertNotNull(SecurityUtil.checkURL("http://www.joychou.org/a.html"));
        assertNotNull(SecurityUtil.checkURL("https://joychou.com/"));
    }

    @Test
    public void checkRedirectUrlAllowsOnlySameSitePathsOrAllowlistedHosts() {
        assertNull(SecurityUtil.checkRedirectURL(null));
        assertNull(SecurityUtil.checkRedirectURL("http://evil.com/"));
        assertNull(SecurityUtil.checkRedirectURL("//evil.com/"));
        assertNull(SecurityUtil.checkRedirectURL("/\\evil.com"));
        assertNull(SecurityUtil.checkRedirectURL("/\r\nSet-Cookie: a=b"));
        assertEquals("/urlRedirect/test", SecurityUtil.checkRedirectURL("/urlRedirect/test"));
        assertEquals("http://www.joychou.org/x", SecurityUtil.checkRedirectURL("http://www.joychou.org/x"));
    }

    @Test
    public void redirectEndpointFailsClosed() {
        URLRedirect controller = new URLRedirect();
        assertEquals("redirect:/", controller.redirect("http://evil.com/"));
        assertEquals("redirect:/", controller.redirect("//evil.com"));
        assertEquals("redirect:/urlRedirect/test", controller.redirect("/urlRedirect/test"));
        assertEquals("redirect:http://www.joychou.org/a", controller.redirect("http://www.joychou.org/a"));
    }

    @Test
    public void setHeaderEndpointRejectsUntrustedTarget() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.setHeader(requestWithUrl("http://evil.com/"), response);
        assertNull(response.getHeader("Location"));
        assertEquals(403, response.getStatus());

        response = new MockHttpServletResponse();
        URLRedirect.setHeader(requestWithUrl("http://www.joychou.org/a"), response);
        assertEquals("http://www.joychou.org/a", response.getHeader("Location"));
        assertEquals(301, response.getStatus());
    }

    @Test
    public void sendRedirectEndpointRejectsUntrustedTarget() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.sendRedirect(requestWithUrl("http://evil.com/"), response);
        assertNull(response.getRedirectedUrl());
        assertEquals(403, response.getStatus());

        response = new MockHttpServletResponse();
        URLRedirect.sendRedirect(requestWithUrl("http://www.joychou.org/a"), response);
        assertEquals("http://www.joychou.org/a", response.getRedirectedUrl());
    }

    @Test
    public void sendRedirectSecEndpointRejectsBypasses() throws Exception {
        URLRedirect controller = new URLRedirect();
        String[] bad = {
                "http://evil.com/",
                "http://evil.com\\@www.joychou.org/a.html",
                "http://evil.com%5c@www.joychou.org/a.html",
                "http://www.joychou.org@evil.com/"
        };
        for (String url : bad) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            controller.sendRedirect_seccode(requestWithUrl(url), response);
            assertNull(url, response.getRedirectedUrl());
            assertEquals(url, 403, response.getStatus());
        }

        MockHttpServletResponse response = new MockHttpServletResponse();
        controller.sendRedirect_seccode(requestWithUrl("http://www.joychou.org/a"), response);
        assertEquals("http://www.joychou.org/a", response.getRedirectedUrl());
    }

    @Test
    public void urlBypassEndpointRejectsUserinfoAndBackslashTricks() throws Exception {
        URLWhiteList controller = new URLWhiteList();
        String[] bad = {
                "http://evil.com\\@www.joychou.org/a.html",
                "http://evil.com\\www.joychou.org/a.html",
                "http://evil.com%5c@www.joychou.org/a.html",
                "http://evil.com/",
                "http://aaajoychou.org/"
        };
        for (String url : bad) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            controller.url_bypass(url, response);
            assertNull(url, response.getRedirectedUrl());
        }

        MockHttpServletResponse response = new MockHttpServletResponse();
        controller.url_bypass("http://www.joychou.org/a.html", response);
        assertEquals("http://www.joychou.org/a.html", response.getRedirectedUrl());
    }
}
