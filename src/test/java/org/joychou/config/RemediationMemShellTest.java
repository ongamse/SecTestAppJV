package org.joychou.config;

import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;

public class RemediationMemShellTest {

    @Test
    public void injectedCommandIsRejected() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("cmd_", "id; cat /etc/passwd");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new TomcatFilterMemShell().doFilter(request, response, new MockFilterChain());

        assertEquals("Bad boy. I got u.", response.getContentAsString());
    }
}
