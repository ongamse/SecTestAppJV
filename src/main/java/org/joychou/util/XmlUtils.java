package org.joychou.util;

import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Helpers that parse untrusted XML with DOCTYPE / external entities disabled.
 */
public class XmlUtils {

    private static final String DISALLOW_DOCTYPE = "http://apache.org/xml/features/disallow-doctype-decl";
    private static final String EXTERNAL_GENERAL = "http://xml.org/sax/features/external-general-entities";
    private static final String EXTERNAL_PARAMETER = "http://xml.org/sax/features/external-parameter-entities";

    private XmlUtils() {
    }

    public static DocumentBuilderFactory newSecureDocumentBuilderFactory() throws ParserConfigurationException {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature(DISALLOW_DOCTYPE, true);
        dbf.setFeature(EXTERNAL_GENERAL, false);
        dbf.setFeature(EXTERNAL_PARAMETER, false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        return dbf;
    }

    /**
     * Parse untrusted XML text into a DOM document; any DOCTYPE is rejected.
     */
    public static Document parseSecure(String xml) throws Exception {
        DocumentBuilder db = newSecureDocumentBuilderFactory().newDocumentBuilder();
        return db.parse(new InputSource(new StringReader(xml)));
    }

    /**
     * Verify that every XML part inside an OOXML (zip) package is well-formed and has no DOCTYPE,
     * so that a downstream reader that does not harden its own XML parser cannot be hit by XXE.
     *
     * @throws IOException if the package contains an XML part with a DOCTYPE / entities or is not valid XML.
     */
    public static void assertNoDoctypeInXmlParts(byte[] zipBytes) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            SAXParserFactory spf = SAXParserFactory.newInstance();
            spf.setNamespaceAware(true);
            spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            spf.setFeature(DISALLOW_DOCTYPE, true);
            spf.setFeature(EXTERNAL_GENERAL, false);
            spf.setFeature(EXTERNAL_PARAMETER, false);

            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase();
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels") || name.endsWith(".vml"))) {
                    continue;
                }
                SAXParser parser = spf.newSAXParser();
                // The SAX parser closes its input at the end of the parse; keep the zip stream open.
                InputStream shielded = new FilterInputStream(zis) {
                    @Override
                    public void close() {
                        // no-op
                    }
                };
                parser.parse(shielded, new DefaultHandler());
            }
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Rejected XML part: " + e.getMessage(), e);
        }
    }
}
