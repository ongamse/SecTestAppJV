package org.joychou.controller.othervulns;

import org.junit.Test;
import org.springframework.mock.web.MockMultipartFile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.fail;

public class RemediationXlsxStreamerXxeTest {

    private static byte[] zipWithWorkbook(String workbookXml) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos)) {
            zos.putNextEntry(new ZipEntry("[Content_Types].xml"));
            zos.write("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"
                    .getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("xl/workbook.xml"));
            zos.write(workbookXml.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("xl/media/data.bin"));
            zos.write(new byte[]{0, 1, 2});
            zos.closeEntry();
        }
        return bos.toByteArray();
    }

    @Test
    public void packageWithDoctypeIsRejected() throws Exception {
        byte[] bad = zipWithWorkbook(
                "<?xml version=\"1.0\"?><!DOCTYPE workbook [<!ENTITY x \"secret\">]><workbook>&x;</workbook>");
        try {
            xlsxStreamerXXE.rejectDoctype(new ByteArrayInputStream(bad));
            fail("DOCTYPE in an xlsx part must be rejected");
        } catch (IllegalArgumentException expected) {
            // rejected
        }
        try {
            new xlsxStreamerXXE().xllx_streamer_xxe(new MockMultipartFile("file", "poc.xlsx", null, bad));
            fail("upload with DOCTYPE must be rejected before xlsx-streamer parses it");
        } catch (IllegalArgumentException expected) {
            // rejected
        }
    }

    @Test
    public void packageWithoutDoctypeIsAccepted() throws Exception {
        byte[] ok = zipWithWorkbook("<workbook><sheets/></workbook>");
        xlsxStreamerXXE.rejectDoctype(new ByteArrayInputStream(ok));
    }
}
