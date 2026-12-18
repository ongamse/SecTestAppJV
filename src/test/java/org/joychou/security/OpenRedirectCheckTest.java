package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertNull;

public class OpenRedirectCheckTest {

    @Test
    public void nullUrlIsRejected() {
        assertNull(SecurityUtil.checkURL(null));
    }

    @Test
    public void foreignAndSchemeRelativeTargetsAreRejected() {
        assertNull(SecurityUtil.checkURL("http://evil.example/"));
        assertNull(SecurityUtil.checkURL("//evil.example/"));
        assertNull(SecurityUtil.checkURL("javascript:alert(1)"));
    }
}
