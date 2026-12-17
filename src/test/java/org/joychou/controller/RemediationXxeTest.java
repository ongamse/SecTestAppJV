package org.joychou.controller;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.StreamException;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationXxeTest {

    private static final String EXCEPT = "xxe except";

    private static final String PLAIN_XML = "<a><b>hello</b></a>";

    // Internal entity only (no network / file access) is enough: a hardened parser rejects any DOCTYPE.
    private static final String DOCTYPE_XML =
            "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"secret\">]><a><b>&x;</b></a>";

    private final XXE xxe = new XXE();

    private static MockHttpServletRequest req(String body) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setContent(body.getBytes(StandardCharsets.UTF_8));
        return r;
    }

    @Test
    public void xmlReaderRejectsDoctypeAndAcceptsPlain() {
        assertEquals(EXCEPT, xxe.xmlReaderVuln(req(DOCTYPE_XML)));
        assertEquals("xmlReader xxe vuln code", xxe.xmlReaderVuln(req(PLAIN_XML)));
    }

    @Test
    public void saxBuilderRejectsDoctypeAndAcceptsPlain() {
        assertEquals(EXCEPT, xxe.SAXBuilderVuln(req(DOCTYPE_XML)));
        assertEquals("SAXBuilder xxe vuln code", xxe.SAXBuilderVuln(req(PLAIN_XML)));
    }

    @Test
    public void saxParserRejectsDoctypeAndAcceptsPlain() {
        assertEquals(EXCEPT, xxe.SAXParserVuln(req(DOCTYPE_XML)));
        assertEquals("SAXParser xxe vuln code", xxe.SAXParserVuln(req(PLAIN_XML)));
    }

    @Test
    public void digesterRejectsDoctypeAndAcceptsPlain() {
        assertEquals(EXCEPT, xxe.DigesterVuln(req(DOCTYPE_XML)));
        assertEquals("Digester xxe vuln code", xxe.DigesterVuln(req(PLAIN_XML)));
    }

    @Test
    public void documentBuilderRejectsDoctypeAndAcceptsPlain() {
        String bad = xxe.DocumentBuilderVuln(req(DOCTYPE_XML));
        assertFalse(bad, bad.contains("secret"));
        assertTrue(bad, bad.contains("DOCTYPE"));
        assertEquals("b: hello\n", xxe.DocumentBuilderVuln(req(PLAIN_XML)));
    }

    @Test
    public void xincludeParserRejectsDoctypeAndIgnoresXInclude() {
        assertEquals(EXCEPT, xxe.DocumentBuilderXincludeVuln(req(DOCTYPE_XML)));
        // With XInclude processing on, an unresolvable include (no fallback) is a fatal error.
        String include = "<root xmlns:xi=\"http://www.w3.org/2001/XInclude\">"
                + "<xi:include parse=\"text\" href=\"file:///nonexistent-xinclude-target\"/></root>";
        assertEquals("DocumentBuilder xinclude xxe vuln code", xxe.DocumentBuilderXincludeVuln(req(include)));
        assertEquals("DocumentBuilder xinclude xxe vuln code", xxe.DocumentBuilderXincludeVuln(req(PLAIN_XML)));
    }

    @Test
    public void xmlReaderViaSaxParserRejectsDoctypeAndAcceptsPlain() {
        assertEquals(EXCEPT, xxe.XMLReaderVuln(req(DOCTYPE_XML)));
        assertEquals("XMLReader xxe vuln code", xxe.XMLReaderVuln(req(PLAIN_XML)));
    }

    @Test
    public void xstreamRejectsDoctypeAndAcceptsPlain() throws Exception {
        XStreamRce controller = new XStreamRce();
        assertEquals("xstream", controller.parseXml(req("<string>ok</string>")));
        try {
            controller.parseXml(req("<?xml version=\"1.0\"?><!DOCTYPE string [<!ENTITY x \"secret\">]><string>&x;</string>"));
            fail("DOCTYPE must be rejected");
        } catch (StreamException expected) {
            // rejected by disallow-doctype-decl
        }
        assertEquals("ok", new XStream(XStreamRce.secureDomDriver()).fromXML("<string>ok</string>"));
    }
}
