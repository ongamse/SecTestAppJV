package org.joychou.util;

import org.joychou.config.WebConfig;
import org.joychou.security.ssrf.SSRFChecker;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationHttpTest {

    private static ArrayList<String> originalBlockedRanges;

    @BeforeClass
    public static void loadConfiguredAddressRanges() {
        originalBlockedRanges = new ArrayList<>(WebConfig.getSsrfBlockIps());
        WebConfig.getSsrfBlockIps().add("127.0.0.0/8");
    }

    @AfterClass
    public static void restoreAddressRanges() {
        WebConfig.getSsrfBlockIps().clear();
        WebConfig.getSsrfBlockIps().addAll(originalBlockedRanges);
    }

    @Test
    public void checkedStreamRejectsIpv4LoopbackAndNonHttpUrls() throws Exception {
        assertRejected("http://127.0.0.1:12345/");
        assertRejected("file:///example");
        assertRejected(null);
    }

    @Test
    public void checkedStreamRejectsIpv6Loopback() throws Exception {
        assertRejected("http://[::1]:12345/");
    }

    @Test
    public void internalIpCheckClassifiesIpv6Addresses() {
        assertTrue(SSRFChecker.isInternalIp("::1"));
        assertTrue(SSRFChecker.isInternalIp("fd00::1"));
        assertTrue(SSRFChecker.isInternalIp("fe80::1"));
        assertTrue(SSRFChecker.isInternalIp("::ffff:127.0.0.1"));
        assertFalse(SSRFChecker.isInternalIp("2606:4700:4700::1111"));
    }

    private void assertRejected(String url) throws Exception {
        try {
            HttpUtils.openCheckedStream(url);
            fail("Expected URL to be rejected: " + url);
        } catch (IOException expected) {
            assertEquals("[-] SSRF check failed", expected.getMessage());
        }
    }
}
