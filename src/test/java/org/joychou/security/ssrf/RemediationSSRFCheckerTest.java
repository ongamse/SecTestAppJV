package org.joychou.security.ssrf;

import org.joychou.controller.URLWhiteList;
import org.joychou.util.HttpUtils;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationSSRFCheckerTest {

    @Test
    public void isSafeUrlRejectsInternalAndNonHttpDestinations() {
        assertFalse(SSRFChecker.isSafeUrl(null));
        assertFalse(SSRFChecker.isSafeUrl("file:///etc/passwd"));
        assertFalse(SSRFChecker.isSafeUrl("http://127.0.0.1/"));
        assertFalse(SSRFChecker.isSafeUrl("http://localhost:8080/"));
        assertFalse(SSRFChecker.isSafeUrl("http://169.254.169.254/latest/meta-data/"));
        assertFalse(SSRFChecker.isSafeUrl("http://10.0.0.1/"));
        assertFalse(SSRFChecker.isSafeUrl("http://192.168.1.1/"));
        assertFalse(SSRFChecker.isSafeUrl("http://[::1]/"));
        assertFalse(SSRFChecker.isSafeUrl("http://0.0.0.0/"));
    }

    @Test
    public void isSafeUrlAcceptsPublicIpLiteral() {
        assertTrue(SSRFChecker.isSafeUrl("http://8.8.8.8/"));
    }

    @Test
    public void openSafeStreamRejectsInternalUrl() {
        try {
            HttpUtils.openSafeStream("http://127.0.0.1:1/");
            fail("internal url must be rejected");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("SSRF"));
        }
    }

    @Test
    public void urlBypassDoesNotRedirectToInternalHost() throws IOException {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new URLWhiteList().url_bypass("http://127.0.0.1/", res);
        assertNull(res.getRedirectedUrl());
    }
}
