package org.joychou.security.ssrf;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationSSRFCheckerTest {

    @Test
    public void internalAndReservedHostsAreRejected() {
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://127.0.0.1/"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://0.0.0.0/"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://10.1.2.3/"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://192.168.1.1/"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://169.254.169.254/latest/meta-data/"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("http://[::1]/"));
    }

    @Test
    public void malformedOrNonHttpUrlsAreRejected() {
        assertTrue(SSRFChecker.isInternalOrReservedUrl(null));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("file:///etc/passwd"));
        assertTrue(SSRFChecker.isInternalOrReservedUrl("not a url"));
        assertTrue(SSRFChecker.isInternalOrReservedHost(null));
        assertTrue(SSRFChecker.isInternalOrReservedHost(""));
    }

    @Test
    public void publicIpIsAccepted() {
        assertFalse(SSRFChecker.isInternalOrReservedUrl("http://93.184.216.34/"));
    }

    @Test
    public void checkSSRFRejectsNonHttpSchemes() {
        assertFalse(SSRFChecker.checkSSRF("file:///etc/passwd", 10));
        assertFalse(SSRFChecker.checkSSRF("jar:file:///tmp/x.jar!/a", 10));
    }
}
