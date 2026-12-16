package org.joychou.security;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.util.ArrayList;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

public class RemediationSecurityTest {

    @Test
    public void commandParserAcceptsAllowedCommandsAndArguments() {
        assertArrayEquals(new String[]{"uname", "-a"}, SecurityUtil.parseAllowedCommand("  uname   -a "));
        assertArrayEquals(new String[]{"whoami"}, SecurityUtil.parseAllowedCommand("whoami"));
    }

    @Test
    public void commandParserRejectsDisallowedCommandsAndShellSyntax() {
        assertNull(SecurityUtil.parseAllowedCommand(null));
        assertNull(SecurityUtil.parseAllowedCommand(" "));
        assertNull(SecurityUtil.parseAllowedCommand("echo hello"));
        assertNull(SecurityUtil.parseAllowedCommand("whoami; id"));
        assertNull(SecurityUtil.parseAllowedCommand("uname $(id)"));
    }

    @Test
    public void objectStreamAcceptsAllowedClass() throws Exception {
        AntObjectInputStream.MyObject value = new AntObjectInputStream.MyObject();
        value.name = "example";
        try (AntObjectInputStream input = inputFor(value)) {
            AntObjectInputStream.MyObject result = (AntObjectInputStream.MyObject) input.readObject();
            assertEquals("example", result.name);
        }
    }

    @Test
    public void objectStreamRejectsClassOutsideAllowlist() throws Exception {
        try (AntObjectInputStream input = inputFor(new ArrayList<String>())) {
            try {
                input.readObject();
                fail("Expected disallowed class to be rejected");
            } catch (InvalidClassException expected) {
                assertEquals("java.util.ArrayList", expected.getMessage().substring(
                        expected.getMessage().lastIndexOf("; ") + 2));
            }
        }
    }

    private AntObjectInputStream inputFor(Object value) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream output = new ObjectOutputStream(bytes)) {
            output.writeObject(value);
        }
        return new AntObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()));
    }
}
