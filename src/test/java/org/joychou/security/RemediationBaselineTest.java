package org.joychou.security;

import org.joychou.dao.User;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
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

    private static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(o);
        oos.close();
        return bos.toByteArray();
    }

    @Test
    public void allowlistedObjectInputStreamAcceptsAllowedTypes() throws Exception {
        User user = new User();
        user.setId(1);
        user.setUsername("admin");
        AntObjectInputStream in = new AntObjectInputStream(new ByteArrayInputStream(serialize(user)));
        User read = (User) in.readObject();
        in.close();
        assertEquals("admin", read.getUsername());
    }

    @Test(expected = InvalidClassException.class)
    public void allowlistedObjectInputStreamRejectsOtherTypes() throws Exception {
        AntObjectInputStream in = new AntObjectInputStream(
                new ByteArrayInputStream(serialize(new java.util.ArrayList<String>())));
        in.readObject();
    }

    @Test
    public void untrustedUrlIsNotAccepted() {
        assertNull(SecurityUtil.checkURL("http://untrusted.example/path"));
    }
}
