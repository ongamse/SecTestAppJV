package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertNull;

public class CommandFilterTest {

    @Test
    public void allowlistedCommandIsSplitIntoArgv() {
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.safeCommandArgv("ls -la /tmp"));
        assertArrayEquals(new String[]{"whoami"}, SecurityUtil.safeCommandArgv("whoami"));
    }

    @Test
    public void shellMetacharactersAreRejected() {
        assertNull(SecurityUtil.safeCommandArgv("ls /tmp;cat /etc/passwd"));
        assertNull(SecurityUtil.safeCommandArgv("whoami && id"));
        assertNull(SecurityUtil.safeCommandArgv("ls $(id)"));
    }

    @Test
    public void nonAllowlistedProgramIsRejected() {
        assertNull(SecurityUtil.safeCommandArgv("open -a Calculator"));
        assertNull(SecurityUtil.safeCommandArgv("curl http://evil"));
        assertNull(SecurityUtil.safeCommandArgv(null));
    }
}
