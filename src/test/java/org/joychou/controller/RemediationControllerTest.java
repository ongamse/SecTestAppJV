package org.joychou.controller;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.servlet.http.HttpServletResponse;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationControllerTest {

    @Test
    public void redirectAllowsLocalPathAndRejectsExternalRedirect() throws Exception {
        URLRedirect controller = new URLRedirect();
        MockHttpServletResponse allowed = new MockHttpServletResponse();
        assertEquals("redirect:/account?tab=profile", controller.redirect("/account?tab=profile", allowed));

        MockHttpServletResponse rejected = new MockHttpServletResponse();
        assertNull(controller.redirect("//untrusted.example/path", rejected));
        assertEquals(HttpServletResponse.SC_FORBIDDEN, rejected.getStatus());
    }

    @Test
    public void headerRedirectRejectsHeaderInjection() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", "/account\r\nX-Injected: yes");
        MockHttpServletResponse response = new MockHttpServletResponse();

        URLRedirect.setHeader(request, response);

        assertEquals(HttpServletResponse.SC_FORBIDDEN, response.getStatus());
        assertNull(response.getHeader("Location"));
    }

    @Test
    public void headerRedirectPreservesSafeLocalPath() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", "/account");
        MockHttpServletResponse response = new MockHttpServletResponse();

        URLRedirect.setHeader(request, response);

        assertEquals(HttpServletResponse.SC_MOVED_PERMANENTLY, response.getStatus());
        assertEquals("/account", response.getHeader("Location"));
    }

    @Test
    public void fileReadAllowsProjectFileAndRejectsTraversal() throws Exception {
        PathTraversal controller = new PathTraversal();

        assertArrayEquals(Files.readAllBytes(Paths.get("pom.xml")), Base64.getDecoder().decode(controller.getImage("pom.xml")));
        assertEquals("Bad boy. Illegal file path.", controller.getImage("../outside.txt"));
        assertEquals("Bad boy. Illegal file path.", controller.getImageSec("%2e%2e/outside.txt"));
    }
}
