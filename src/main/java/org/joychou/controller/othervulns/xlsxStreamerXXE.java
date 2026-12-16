package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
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
        byte[] content = file.getBytes();
        // The XML parser inside xlsx-streamer cannot be configured, so reject any package
        // whose XML parts declare a DOCTYPE (required for entity based XXE) before parsing.
        rejectXmlDoctype(content);
        StreamingReader.builder().open(new ByteArrayInputStream(content));
    }


    /**
     * Throw if any XML part of the OOXML (zip) package contains a DOCTYPE declaration
     * or uses a non ASCII-compatible encoding that could hide one.
     */
    private static void rejectXmlDoctype(byte[] content) throws IOException {
        final byte[] pattern = "<!doctype".getBytes(StandardCharsets.US_ASCII);
        byte[] buf = new byte[8192];
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(content))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (!(name.endsWith(".xml") || name.endsWith(".rels") || name.endsWith(".vml"))) {
                    continue;
                }
                int matched = 0;
                long pos = 0;
                int first = -1;
                int n;
                while ((n = zis.read(buf)) > 0) {
                    for (int i = 0; i < n; i++, pos++) {
                        int b = buf[i] & 0xFF;
                        if (pos == 0) {
                            first = b;
                            // Must start with '<', whitespace or the UTF-8 BOM; rejects UTF-16/32/EBCDIC
                            if (!(b == 0x3C || b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D || b == 0xEF)) {
                                throw new IOException("Unsupported XML encoding in " + entry.getName());
                            }
                        } else if (pos == 1 && first == 0x3C && b == 0x00) {
                            throw new IOException("Unsupported XML encoding in " + entry.getName());
                        }
                        int lower = (b >= 'A' && b <= 'Z') ? b + 32 : b;
                        if (lower == pattern[matched]) {
                            matched++;
                            if (matched == pattern.length) {
                                throw new IOException("DOCTYPE is not allowed in " + entry.getName());
                            }
                        } else {
                            matched = (b == '<') ? 1 : 0;
                        }
                    }
                }
            }
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
