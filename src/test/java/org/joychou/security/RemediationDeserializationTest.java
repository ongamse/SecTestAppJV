package org.joychou.security;

import org.joychou.dao.User;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.util.ArrayList;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

public class RemediationDeserializationTest {

    private static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(o);
        oos.close();
        return bos.toByteArray();
    }

    @Test
    public void allowedClassIsDeserialized() throws Exception {
        User user = new User();
        user.setId(1);
        user.setUsername("admin");
        AntObjectInputStream in = new AntObjectInputStream(new ByteArrayInputStream(serialize(user)));
        User out = (User) in.readObject();
        in.close();
        assertEquals("admin", out.getUsername());
    }

    @Test
    public void unlistedClassIsRejected() throws Exception {
        AntObjectInputStream in = new AntObjectInputStream(
                new ByteArrayInputStream(serialize(new ArrayList<String>())));
        try {
            in.readObject();
            fail("expected InvalidClassException");
        } catch (InvalidClassException expected) {
            // allowlist rejected the class
        } finally {
            in.close();
        }
    }
}
