package org.joychou.controller;

import org.joychou.controller.othervulns.xlsxStreamerXXE;
import org.joychou.util.XmlUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationXxeTest {

    private static final String EXCEPT = "xxe except";
    private static final String MARKER = "XXE-SECRET-MARKER-12345";
    private static final String LEGIT = "<root><name>joychou</name></root>";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private String maliciousXml() throws IOException {
        File secret = tmp.newFile("secret.txt");
        Files.write(secret.toPath(), MARKER.getBytes(StandardCharsets.UTF_8));
        return "<?xml version=\"1.0\"?>"
                + "<!DOCTYPE root [<!ENTITY xxe SYSTEM \"" + secret.toURI() + "\">]>"
                + "<root>&xxe;</root>";
    }

    private static MockHttpServletRequest post(String body) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/xxe");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @Test
    public void xmlReaderRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.xmlReaderVuln(post(maliciousXml())));
        assertEquals("xmlReader xxe vuln code", c.xmlReaderVuln(post(LEGIT)));
    }

    @Test
    public void saxBuilderRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.SAXBuilderVuln(post(maliciousXml())));
        assertEquals("SAXBuilder xxe vuln code", c.SAXBuilderVuln(post(LEGIT)));
    }

    @Test
    public void saxParserRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.SAXParserVuln(post(maliciousXml())));
        assertEquals("SAXParser xxe vuln code", c.SAXParserVuln(post(LEGIT)));
    }

    @Test
    public void digesterRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.DigesterVuln(post(maliciousXml())));
        assertEquals("Digester xxe vuln code", c.DigesterVuln(post(LEGIT)));
    }

    @Test
    public void documentBuilderRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        String malicious = c.DocumentBuilderVuln(post(maliciousXml()));
        assertFalse(malicious.contains(MARKER));
        assertTrue(malicious.contains("DOCTYPE"));
        String legit = c.DocumentBuilderVuln(post(LEGIT));
        assertTrue(legit.contains("name: joychou"));
    }

    @Test
    public void documentBuilderXincludeRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.DocumentBuilderXincludeVuln(post(maliciousXml())));
        assertEquals("DocumentBuilder xinclude xxe vuln code", c.DocumentBuilderXincludeVuln(post(LEGIT)));
    }

    @Test
    public void xmlReaderViaSaxParserRejectsDoctypeAndAcceptsLegit() throws Exception {
        XXE c = new XXE();
        assertEquals(EXCEPT, c.XMLReaderVuln(post(maliciousXml())));
        assertEquals("XMLReader xxe vuln code", c.XMLReaderVuln(post(LEGIT)));
    }

    @Test
    public void xstreamEndpointRejectsDoctypeAndAcceptsLegit() throws Exception {
        XStreamRce c = new XStreamRce();
        try {
            c.parseXml(post(maliciousXml()));
            fail("DOCTYPE must be rejected");
        } catch (Exception expected) {
            assertNotNull(expected);
        }
        String legit = "<org.joychou.dao.User><id>1</id><username>a</username></org.joychou.dao.User>";
        assertEquals("xstream", c.parseXml(post(legit)));
    }

    private static byte[] zip(String entryName, String content) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos)) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return bos.toByteArray();
    }

    @Test
    public void xlsxPackageWithDoctypeIsRejected() throws Exception {
        byte[] bad = zip("xl/workbook.xml", maliciousXml());
        try {
            XmlUtils.assertNoDoctypeInXmlParts(bad);
            fail("DOCTYPE in an OOXML part must be rejected");
        } catch (IOException expected) {
            assertNotNull(expected);
        }
        try {
            xlsxStreamerXXE.openSecure(new ByteArrayInputStream(bad));
            fail("DOCTYPE in an OOXML part must be rejected");
        } catch (IOException expected) {
            assertNotNull(expected);
        }
    }

    @Test
    public void xlsxPackageWithPlainXmlIsAccepted() throws Exception {
        XmlUtils.assertNoDoctypeInXmlParts(zip("xl/workbook.xml", LEGIT));
    }
}
