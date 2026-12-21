package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationBaselineTest {

    @Test
    public void untrustedUrlIsNotAccepted() {
        assertNull(SecurityUtil.checkURL("http://untrusted.example/path"));
    }

    @Test
    public void cmdArgvRejectsShellMetacharactersAndUnlistedCommands() {
        assertNull(SecurityUtil.cmdArgv("whoami; cat /etc/passwd"));
        assertNull(SecurityUtil.cmdArgv("ls -la /tmp | nc host 1"));
        assertNull(SecurityUtil.cmdArgv("ls $(id)"));
        assertNull(SecurityUtil.cmdArgv("curl http://evil"));
        assertNull(SecurityUtil.cmdArgv("/bin/sh -c id"));
        assertNull(SecurityUtil.cmdArgv(null));
    }

    @Test
    public void cmdArgvAcceptsAllowlistedCommand() {
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.cmdArgv("ls -la /tmp"));
        assertArrayEquals(new String[]{"whoami"}, SecurityUtil.cmdArgv("whoami"));
    }

    @Test
    public void sanitizeHeaderValueStripsControlCharacters() {
        assertNull(org.joychou.util.WebUtils.sanitizeHeaderValue(null));
        assertEquals("http://a.comSet-Cookie: x=1",
                org.joychou.util.WebUtils.sanitizeHeaderValue("http://a.com\r\nSet-Cookie: x=1"));
        assertEquals("abc", org.joychou.util.WebUtils.sanitizeHeaderValue("a\nb\rc"));
        assertEquals("http://a.com/x", org.joychou.util.WebUtils.sanitizeHeaderValue("http://a.com/x"));
    }

    @Test
    public void hostFilterRejectsInjection() {
        assertNull(SecurityUtil.hostFilter("hacked by joychou;cat /etc/passwd"));
        assertNull(SecurityUtil.hostFilter("a.com|id"));
        assertEquals("localhost:8080", SecurityUtil.hostFilter("localhost:8080"));
    }
}
