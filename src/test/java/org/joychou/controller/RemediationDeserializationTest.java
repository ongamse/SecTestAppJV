package org.joychou.controller;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.ForbiddenClassException;
import org.joychou.config.Constants;
import org.joychou.dao.User;
import org.joychou.security.AntObjectInputStream;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.yaml.snakeyaml.constructor.ConstructorException;

import javax.servlet.http.Cookie;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationDeserializationTest {

    private static final String YAML_GADGET =
            "!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL "
                    + "[\"http://127.0.0.1:1/yaml-payload.jar\"]]]]";

    private static byte[] serialize(Serializable o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(o);
        oos.close();
        return bos.toByteArray();
    }

    private static MockHttpServletRequest cookieRequest(Serializable o) throws Exception {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setCookies(new Cookie(Constants.REMEMBER_ME_COOKIE,
                Base64.getEncoder().encodeToString(serialize(o))));
        return r;
    }

    // ---- SnakeYAML ----

    @Test
    public void yamlVulnEndpointRejectsGlobalTags() {
        try {
            new Rce().yarm(YAML_GADGET);
            fail("global YAML tag must be rejected");
        } catch (ConstructorException expected) {
            // SafeConstructor refuses arbitrary class instantiation
        }
    }

    @Test
    public void yamlStillParsesPlainDocuments() {
        new Rce().yarm("a: 1\nb: [x, y]\n");
    }

    // ---- ObjectInputStream ----

    @Test
    public void objectInputStreamRejectsNonAllowlistedClasses() throws Exception {
        byte[] data = serialize(new HashMap<String, String>());
        try {
            new AntObjectInputStream(new ByteArrayInputStream(data)).readObject();
            fail("HashMap is not allowlisted");
        } catch (InvalidClassException expected) {
            // rejected before the class is loaded
        }
    }

    @Test
    public void objectInputStreamStillReadsAllowlistedClasses() throws Exception {
        User u = new User();
        u.setId(7);
        u.setUsername("admin");
        Object o = new AntObjectInputStream(new ByteArrayInputStream(serialize(u))).readObject();
        assertEquals("admin", ((User) o).getUsername());
        assertEquals("hello",
                new AntObjectInputStream(new ByteArrayInputStream(serialize("hello"))).readObject());
        assertEquals(Integer.valueOf(3),
                new AntObjectInputStream(new ByteArrayInputStream(serialize(3))).readObject());
    }

    @Test
    public void rememberMeVulnEndpointRejectsGadgetClasses() throws Exception {
        Deserialize d = new Deserialize();
        try {
            d.rememberMeVul(cookieRequest(new ArrayList<String>()));
            fail("non-allowlisted class must be rejected");
        } catch (InvalidClassException expected) {
            // allowlist enforced
        }
        assertEquals("Are u ok?", d.rememberMeVul(cookieRequest("benign")));
    }

    @Test
    public void rememberMeSecurityEndpointRejectsNonAllowlistedAndAcceptsAllowed() throws Exception {
        Deserialize d = new Deserialize();
        String rejected = d.rememberMeBlackClassCheck(cookieRequest(new HashMap<String, String>()));
        assertTrue(rejected, rejected.contains("Unauthorized deserialization attempt"));
        assertEquals("I'm very OK.", d.rememberMeBlackClassCheck(cookieRequest("benign")));
    }

    @Test
    public void allowlistHandlesArrayDescriptors() {
        assertTrue(AntObjectInputStream.isAllowed("[B"));
        assertTrue(AntObjectInputStream.isAllowed("[Ljava.lang.String;"));
        assertFalse(AntObjectInputStream.isAllowed("[Ljava.util.HashMap;"));
        assertFalse(AntObjectInputStream.isAllowed("java.net.InetAddress"));
        assertFalse(AntObjectInputStream.isAllowed("org.apache.commons.collections.functors.InvokerTransformer"));
    }

    // ---- XStream ----

    @Test
    public void xstreamRejectsGadgetTypes() throws Exception {
        String gadget = "<java.lang.ProcessBuilder><command><string>id</string></command></java.lang.ProcessBuilder>";
        try {
            new XStreamRce().parseXml(xmlRequest(gadget));
            fail("ProcessBuilder must be rejected by the XStream allowlist");
        } catch (ForbiddenClassException expected) {
            // not allowlisted
        }
    }

    @Test
    public void xstreamStillParsesAllowlistedTypes() throws Exception {
        XStream xs = XStreamRce.secureXStream();
        assertEquals("ok", xs.fromXML("<string>ok</string>"));
        User u = (User) xs.fromXML(
                "<org.joychou.dao.User><id>1</id><username>admin</username></org.joychou.dao.User>");
        assertEquals("admin", u.getUsername());
        assertEquals("xstream", new XStreamRce().parseXml(xmlRequest("<string>ok</string>")));
    }

    private static MockHttpServletRequest xmlRequest(String body) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setContent(body.getBytes(StandardCharsets.UTF_8));
        return r;
    }
}
