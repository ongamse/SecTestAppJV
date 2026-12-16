package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import org.xml.sax.Attributes;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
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
        byte[] content = file.getBytes();
        rejectXmlWithDoctype(content);
        StreamingReader.builder().open(new ByteArrayInputStream(content));
    }


    /**
     * xlsx-streamer 2.0.0 parses the package XML parts with an XMLInputFactory that cannot be
     * configured from here, so reject any XML part declaring a DOCTYPE (the vector for XXE)
     * before handing the upload to the library. Only the prolog is parsed: parsing stops at
     * the root element.
     */
    private static void rejectXmlWithDoctype(byte[] xlsx) throws IOException {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        try {
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            spf.setNamespaceAware(true);
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("Cannot configure secure XML parser", e);
        }

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(xlsx))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase();
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                try {
                    SAXParser parser = spf.newSAXParser();
                    parser.parse(new NoCloseInputStream(zis), new StopAtRootHandler());
                } catch (StopParsing ok) {
                    // DOCTYPE-free prolog and root element reached
                } catch (SAXException | ParserConfigurationException e) {
                    throw new IOException("Rejected XML part: " + entry.getName(), e);
                }
            }
        }
    }

    private static class StopParsing extends SAXException {
    }

    private static class StopAtRootHandler extends DefaultHandler {
        @Override
        public void startElement(String uri, String localName, String qName, Attributes attributes)
                throws SAXException {
            throw new StopParsing();
        }
    }

    private static class NoCloseInputStream extends java.io.FilterInputStream {
        NoCloseInputStream(java.io.InputStream in) {
            super(in);
        }

        @Override
        public void close() {
            // keep the underlying ZipInputStream open for the next entry
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
