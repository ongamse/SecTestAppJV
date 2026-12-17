package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertNull;

public class RemediationBaselineTest {

    @Test
    public void cmdArgvAcceptsAllowlistedCommand() {
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.cmdArgv("ls -la /tmp"));
    }

    @Test
    public void cmdArgvRejectsInjectionAndUnknownCommands() {
        assertNull(SecurityUtil.cmdArgv("whoami; cat /etc/passwd"));
        assertNull(SecurityUtil.cmdArgv("ls /tmp|id"));
        assertNull(SecurityUtil.cmdArgv("ls $(id)"));
        assertNull(SecurityUtil.cmdArgv("rm -rf /"));
        assertNull(SecurityUtil.cmdArgv("/bin/sh -c id"));
        assertNull(SecurityUtil.cmdArgv(null));
    }

    @Test
    public void untrustedUrlIsNotAccepted() {
        assertNull(SecurityUtil.checkURL("http://untrusted.example/path"));
    }
}
