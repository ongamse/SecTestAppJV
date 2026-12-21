package org.joychou.controller;

import org.joychou.security.AntObjectInputStream;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.servlet.http.Cookie;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Date;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationDeserializationTest {

    private static final String YAML_GADGET =
            "!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL "
                    + "[\"http://127.0.0.1:1/x.jar\"]]]]";

    private static final String XSTREAM_GADGET =
            "<java.util.PriorityQueue><int>2</int></java.util.PriorityQueue>";

    private static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(out);
        oos.writeObject(o);
        oos.close();
        return out.toByteArray();
    }

    private static MockHttpServletRequest cookieReq(byte[] payload) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setCookies(new Cookie("rememberMe", Base64.getEncoder().encodeToString(payload)));
        return r;
    }

    @Test
    public void yamlVulnEndpointRejectsGlobalTags() {
        try {
            new Rce().yarm(YAML_GADGET);
            fail("global YAML tag must be rejected");
        } catch (RuntimeException expected) {
            // ok
        }
    }

    @Test
    public void yamlVulnEndpointStillParsesPlainYaml() {
        new Rce().yarm("a: 1\nb: [x, y]");
    }

    @Test
    public void rememberMeVulRejectsNonAllowlistedClass() throws Exception {
        String res = new Deserialize().rememberMeVul(cookieReq(serialize(new Date())));
        assertTrue(res, res.contains("Unauthorized deserialization attempt"));
    }

    @Test
    public void rememberMeVulStillAcceptsAllowedClass() throws Exception {
        String res = new Deserialize().rememberMeVul(cookieReq(serialize("hello")));
        assertEquals("Are u ok?", res);
    }

    @Test
    public void antObjectInputStreamAllowlist() throws Exception {
        try {
            new AntObjectInputStream(new ByteArrayInputStream(serialize(new Date()))).readObject();
            fail("class outside allowlist must be rejected");
        } catch (InvalidClassException expected) {
            // ok
        }
        Object o = new AntObjectInputStream(new ByteArrayInputStream(serialize(new String[]{"a"}))).readObject();
        assertEquals("a", ((String[]) o)[0]);
    }

    @Test
    public void xstreamRejectsUnlistedTypes() throws Exception {
        try {
            new XStreamRce().parseXml(req(XSTREAM_GADGET));
            fail("type outside allowlist must be rejected");
        } catch (Exception expected) {
            // ok
        }
    }

    @Test
    public void xstreamAcceptsAllowedTypes() throws Exception {
        XStreamRce c = new XStreamRce();
        assertEquals("xstream", c.parseXml(req("<string>hello</string>")));
        assertEquals("xstream",
                c.parseXml(req("<org.joychou.dao.User><id>1</id><username>a</username></org.joychou.dao.User>")));
    }

    private static MockHttpServletRequest req(String body) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setContent(body.getBytes(StandardCharsets.UTF_8));
        return r;
    }
}
