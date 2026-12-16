package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertNull;

public class RemediationBaselineTest {

    @Test
    public void untrustedUrlIsNotAccepted() {
        assertNull(SecurityUtil.checkURL("http://untrusted.example/path"));
    }
}
