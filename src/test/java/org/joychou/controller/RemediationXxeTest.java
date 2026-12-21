package org.joychou.controller;

import org.joychou.controller.othervulns.xlsxStreamerXXE;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationXxeTest {

    private static final String XXE_PAYLOAD =
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
                    + "<foo>&xxe;</foo>";
    private static final String BENIGN = "<?xml version=\"1.0\"?><foo><bar>hello</bar></foo>";

    private static MockHttpServletRequest req(String body) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setContent(body.getBytes(StandardCharsets.UTF_8));
        return r;
    }

    @Test
    public void doctypePayloadIsRejectedByFormerlyVulnerableEndpoints() {
        XXE c = new XXE();
        assertEquals("xxe except", c.xmlReaderVuln(req(XXE_PAYLOAD)));
        assertEquals("xxe except", c.SAXBuilderVuln(req(XXE_PAYLOAD)));
        assertEquals("xxe except", c.SAXParserVuln(req(XXE_PAYLOAD)));
        assertEquals("xxe except", c.DigesterVuln(req(XXE_PAYLOAD)));
        assertEquals("xxe except", c.DocumentBuilderXincludeVuln(req(XXE_PAYLOAD)));
        assertEquals("xxe except", c.XMLReaderVuln(req(XXE_PAYLOAD)));
        assertTrue(c.DocumentBuilderVuln(req(XXE_PAYLOAD)).contains("DOCTYPE"));
    }

    @Test
    public void benignXmlStillParses() {
        XXE c = new XXE();
        assertEquals("xmlReader xxe vuln code", c.xmlReaderVuln(req(BENIGN)));
        assertEquals("SAXBuilder xxe vuln code", c.SAXBuilderVuln(req(BENIGN)));
        assertEquals("SAXParser xxe vuln code", c.SAXParserVuln(req(BENIGN)));
        assertEquals("XMLReader xxe vuln code", c.XMLReaderVuln(req(BENIGN)));
        assertEquals("DocumentBuilder xinclude xxe vuln code", c.DocumentBuilderXincludeVuln(req(BENIGN)));
        assertTrue(c.DocumentBuilderVuln(req(BENIGN)).contains("bar: hello"));
    }

    @Test
    public void xstreamEndpointRejectsDoctypeButAcceptsPlainXml() throws Exception {
        XStreamRce c = new XStreamRce();
        try {
            c.parseXml(req(XXE_PAYLOAD));
            fail("DOCTYPE must be rejected");
        } catch (Exception expected) {
            assertFalse(expected.getMessage() == null);
        }
        assertEquals("xstream", c.parseXml(req("<string>hello</string>")));
    }

    private static byte[] xlsxWith(String sheetXml) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ZipOutputStream zip = new ZipOutputStream(out);
        zip.putNextEntry(new ZipEntry("xl/workbook.xml"));
        zip.write(sheetXml.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
        zip.putNextEntry(new ZipEntry("xl/other.xml"));
        zip.write(BENIGN.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
        zip.close();
        return out.toByteArray();
    }

    @Test
    public void xlsxWithDoctypeIsRejected() throws Exception {
        try {
            xlsxStreamerXXE.assertNoDoctypeInXlsx(new ByteArrayInputStream(xlsxWith(XXE_PAYLOAD)));
            fail("DOCTYPE in xlsx part must be rejected");
        } catch (IOException expected) {
            // ok
        }
    }

    @Test
    public void xlsxWithoutDoctypeIsAccepted() throws Exception {
        xlsxStreamerXXE.assertNoDoctypeInXlsx(new ByteArrayInputStream(xlsxWith(BENIGN)));
    }
}
