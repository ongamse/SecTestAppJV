package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.FileInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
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
        try (InputStream in = file.getInputStream()) {
            rejectDoctype(in);
        }
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Parse every XML part of the xlsx package with DOCTYPE and external entities disabled, so a package
     * carrying an entity declaration is rejected before xlsx-streamer's own (unhardened) XML parsing.
     *
     * @throws IllegalArgumentException if a part is not well-formed or declares a DOCTYPE
     */
    static void rejectDoctype(InputStream xlsx) throws IOException {
        try {
            SAXParserFactory spf = SAXParserFactory.newInstance();
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            SAXParser parser = spf.newSAXParser();

            ZipInputStream zip = new ZipInputStream(xlsx);
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (!(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                parser.reset();
                // Do not let the parser close the shared zip stream.
                parser.parse(new CloseShieldInputStream(zip), new DefaultHandler());
            }
        } catch (SAXException | ParserConfigurationException e) {
            throw new IllegalArgumentException("Rejected xlsx: unsafe or malformed XML part");
        }
    }

    private static final class CloseShieldInputStream extends FilterInputStream {
        CloseShieldInputStream(InputStream in) {
            super(in);
        }

        @Override
        public void close() {
            // keep the underlying zip stream open
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
