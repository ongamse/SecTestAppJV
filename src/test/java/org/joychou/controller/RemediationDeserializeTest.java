package org.joychou.controller;

import com.thoughtworks.xstream.security.ForbiddenClassException;
import org.joychou.dao.User;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.servlet.http.Cookie;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationDeserializeTest {

    /** Stand-in for a gadget: a side effect in readObject proves instantiation happened. */
    public static class Gadget implements Serializable {
        private static final long serialVersionUID = 1L;
        public static volatile boolean triggered = false;

        private void readObject(java.io.ObjectInputStream in) throws IOException, ClassNotFoundException {
            in.defaultReadObject();
            triggered = true;
        }
    }

    private static String b64(Object o) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(o);
        }
        return Base64.getEncoder().encodeToString(bos.toByteArray());
    }

    private static MockHttpServletRequest withCookie(String value) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/deserialize/rememberMe/vuln");
        request.setCookies(new Cookie("rememberMe", value));
        return request;
    }

    @Test
    public void rememberMeRejectsUnexpectedClass() throws Exception {
        Gadget.triggered = false;
        Deserialize c = new Deserialize();
        try {
            c.rememberMeVul(withCookie(b64(new Gadget())));
            fail("unexpected class must be rejected");
        } catch (InvalidClassException expected) {
            assertTrue(expected.getMessage().contains("Unauthorized"));
        }
        assertFalse(Gadget.triggered);
    }

    @Test
    public void rememberMeRejectsUnexpectedClassInsideAllowedContainer() throws Exception {
        Gadget.triggered = false;
        Deserialize c = new Deserialize();
        try {
            c.rememberMeVul(withCookie(b64(new Object[]{new Gadget()})));
            fail("unexpected array element class must be rejected");
        } catch (InvalidClassException expected) {
            assertTrue(expected.getMessage().contains("Unauthorized"));
        }
        assertFalse(Gadget.triggered);
    }

    @Test
    public void rememberMeAcceptsLegitObject() throws Exception {
        User user = new User();
        user.setId(1);
        user.setUsername("a");
        assertEquals("Are u ok?", new Deserialize().rememberMeVul(withCookie(b64(user))));
        assertEquals("Are u ok?", new Deserialize().rememberMeVul(withCookie(b64("hello"))));
    }

    @Test
    public void securityEndpointRejectsUnexpectedClassAndAcceptsLegit() throws Exception {
        Gadget.triggered = false;
        Deserialize c = new Deserialize();
        String rejected = c.rememberMeBlackClassCheck(withCookie(b64(new Gadget())));
        assertTrue(rejected.contains("Unauthorized"));
        assertFalse(Gadget.triggered);

        User user = new User();
        user.setId(1);
        assertEquals("I'm very OK.", c.rememberMeBlackClassCheck(withCookie(b64(user))));
    }

    private static MockHttpServletRequest post(String body) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/xstream");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @Test
    public void xstreamRejectsUnexpectedTypesAndAcceptsLegit() throws Exception {
        XStreamRce c = new XStreamRce();
        String malicious = "<java.io.File><path>/tmp/xstream-rce</path></java.io.File>";
        try {
            c.parseXml(post(malicious));
            fail("type outside the allowlist must be rejected");
        } catch (ForbiddenClassException expected) {
            assertTrue(expected.getMessage().contains("java.io.File"));
        }
        String legit = "<org.joychou.dao.User><id>1</id><username>a</username></org.joychou.dao.User>";
        assertEquals("xstream", c.parseXml(post(legit)));
    }

    @Test
    public void yamlEndpointRejectsArbitraryClassTags() {
        Rce c = new Rce();
        try {
            c.yarm("!!java.io.File [\"/tmp/x\"]");
            fail("arbitrary YAML class tags must be rejected");
        } catch (RuntimeException expected) {
            assertTrue(expected instanceof org.yaml.snakeyaml.error.YAMLException);
        }
        c.yarm("a: 1");
    }
}
