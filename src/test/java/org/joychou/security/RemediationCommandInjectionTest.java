package org.joychou.security;

import org.joychou.controller.SpEL;
import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

public class RemediationCommandInjectionTest {

    @Test
    public void shellMetacharactersAreRejected() {
        assertNull(SecurityUtil.parseAllowedCommand("whoami; cat /etc/passwd"));
        assertNull(SecurityUtil.parseAllowedCommand("ls /tmp && id"));
        assertNull(SecurityUtil.parseAllowedCommand("ls $(id)"));
        assertNull(SecurityUtil.parseAllowedCommand("ls `id`"));
    }

    @Test
    public void nonAllowlistedExecutableIsRejected() {
        assertNull(SecurityUtil.parseAllowedCommand("bash -c id"));
        assertNull(SecurityUtil.parseAllowedCommand("curl http"));
        assertNull(SecurityUtil.parseAllowedCommand(null));
        assertNull(SecurityUtil.parseAllowedCommand("  "));
    }

    @Test
    public void legitimateCommandIsParsedToArgv() {
        assertEquals(Arrays.asList("whoami"), SecurityUtil.parseAllowedCommand("whoami"));
        assertEquals(Arrays.asList("ls", "-la", "/tmp"), SecurityUtil.parseAllowedCommand("ls -la /tmp"));
    }

    @Test
    public void spelTypeReferencesAreRejected() {
        try {
            new SpEL().rce("T(java.lang.Runtime).getRuntime().exec('id')");
            fail("expected SpEL evaluation to be rejected");
        } catch (RuntimeException expected) {
            // rejected
        }
    }

    @Test
    public void spelLiteralStillWorks() {
        assertEquals("3", new SpEL().rce("1+2"));
    }
}
