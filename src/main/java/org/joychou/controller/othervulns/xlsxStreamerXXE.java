package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import java.io.FileInputStream;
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
        // xlsx-streamer 2.0.0 parses the XML parts with a DTD-enabled parser, so
        // reject any package whose XML parts declare a DOCTYPE/ENTITY before parsing.
        try (InputStream in = file.getInputStream()) {
            rejectXmlWithDtd(in);
        }
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Scan every XML part (.xml / .rels) of an OOXML zip package and throw if it
     * contains a DOCTYPE or ENTITY declaration. NUL bytes are ignored so UTF-16
     * encoded parts cannot hide the markers.
     */
    static void rejectXmlWithDtd(InputStream packageStream) throws IOException {
        try (ZipInputStream zip = new ZipInputStream(packageStream)) {
            byte[] buf = new byte[8192];
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                StringBuilder window = new StringBuilder();
                int n;
                while ((n = zip.read(buf)) != -1) {
                    for (int i = 0; i < n; i++) {
                        if (buf[i] == 0) {
                            continue;
                        }
                        window.append(Character.toLowerCase((char) (buf[i] & 0xFF)));
                        if (window.length() > DTD_MARKER_LEN) {
                            window.deleteCharAt(0);
                        }
                        if (window.indexOf("<!doctype") >= 0 || window.indexOf("<!entity") >= 0) {
                            throw new IllegalArgumentException("XML DTD/ENTITY declarations are not allowed");
                        }
                    }
                }
            }
        }
    }

    private static final int DTD_MARKER_LEN = "<!doctype".length();


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
