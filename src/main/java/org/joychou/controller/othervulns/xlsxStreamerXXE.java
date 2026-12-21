package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import java.io.FileInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;


/**
 * Desc:  xlsx-streamer xxe vuln code
 * Usage: xl/workbook.xml
 * Ref:   https://www.itread01.com/hkpcyyp.html
 * Fix:   update xlsx-streamer to 2.1.0 or above
 *
 * @author JoyChou @2019-09-05
 */
@Controller
@RequestMapping("xlsx-streamer")
public class xlsxStreamerXXE {


    @GetMapping("/upload")
    public String index() {
        return "xxe_upload"; // return xxe_upload.html page
    }


    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        // xlsx-streamer 2.0.0 parses the package XML parts with a default (XXE-prone) parser,
        // so reject any package whose XML parts declare a DOCTYPE before handing it over.
        try (InputStream check = file.getInputStream()) {
            assertNoDoctypeInXlsx(check);
        }
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Reject xlsx (zip) packages containing an XML part with a DOCTYPE declaration.
     * A DOCTYPE always precedes the root element, so each part is only parsed up to its root start tag.
     */
    public static void assertNoDoctypeInXlsx(InputStream xlsx) throws IOException {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        try {
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        } catch (Exception e) {
            throw new IOException("Unable to configure secure XML parser", e);
        }

        ZipInputStream zip = new ZipInputStream(xlsx);
        ZipEntry entry;
        while ((entry = zip.getNextEntry()) != null) {
            String name = entry.getName().toLowerCase();
            if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                continue;
            }
            InputStream part = new FilterInputStream(zip) {
                @Override
                public void close() {
                    // keep the zip stream open between entries
                }
            };
            try {
                spf.newSAXParser().parse(new InputSource(part), new DefaultHandler() {
                    @Override
                    public void startElement(String uri, String localName, String qName, Attributes attrs)
                            throws SAXException {
                        throw new StopParsingException();
                    }
                });
            } catch (StopParsingException ignored) {
                // root element reached without a DOCTYPE
            } catch (SAXException e) {
                throw new IOException("Rejected XML part " + entry.getName() + ": " + e.getMessage(), e);
            } catch (ParserConfigurationException e) {
                throw new IOException("Unable to create secure XML parser", e);
            }
        }
    }

    private static final class StopParsingException extends SAXException {
        StopParsingException() {
            super("stop");
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
