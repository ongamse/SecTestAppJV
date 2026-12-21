package org.joychou.controller;

import org.apache.commons.codec.binary.Base64;
import org.joychou.security.SecurityUtil;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.UUID;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationPathTraversalTest {

    private static final String DENIED = "Bad boy. Illegal file path.";
    private static final String MARKER = "PATH-TRAVERSAL-MARKER-12345";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    // ---- SecurityUtil helpers ----

    @Test
    public void resolveInBaseDirRejectsEscapes() throws Exception {
        String base = tmp.getRoot().getAbsolutePath();
        String[] bad = {"../x", "a/../../x", "/etc/passwd", "", "a\0b", "."};
        for (String p : bad) {
            try {
                SecurityUtil.resolveInBaseDir(base, p);
                fail("must be rejected: " + p);
            } catch (IOException expected) {
                assertTrue(expected.getMessage().contains("Illegal"));
            }
        }
    }

    @Test
    public void resolveInBaseDirAcceptsContainedPath() throws Exception {
        File f = tmp.newFile("ok.txt");
        Path p = SecurityUtil.resolveInBaseDir(tmp.getRoot().getAbsolutePath(), "ok.txt");
        assertEquals(f.toPath().toRealPath(), p);
    }

    @Test
    public void safeBaseNameStripsDirectories() {
        assertEquals("a.png", SecurityUtil.safeBaseName("../../etc/a.png"));
        assertEquals("a.png", SecurityUtil.safeBaseName("..\\..\\a.png"));
        assertEquals("a.png", SecurityUtil.safeBaseName("a.png"));
        assertNull(SecurityUtil.safeBaseName(".."));
        assertNull(SecurityUtil.safeBaseName("a/"));
        assertNull(SecurityUtil.safeBaseName(null));
    }

    // ---- PathTraversal controller ----

    @Test
    public void getImgBase64RejectsTraversalAndAbsolutePaths() throws Exception {
        File secret = tmp.newFile("secret.txt");
        Files.write(secret.toPath(), MARKER.getBytes(StandardCharsets.UTF_8));
        PathTraversal c = new PathTraversal();

        // absolute path outside the working directory
        assertEquals(DENIED, c.getImgBase64(secret.getAbsolutePath()));
        assertEquals(DENIED, c.getImageSec(secret.getAbsolutePath()));

        // relative traversal out of the working directory
        Path rel = Paths.get(System.getProperty("user.dir")).toAbsolutePath()
                .relativize(secret.toPath().toAbsolutePath());
        assertEquals(DENIED, c.getImgBase64(rel.toString()));
        assertEquals(DENIED, c.getImgBase64("../../../../../../../../etc/passwd"));
    }

    @Test
    public void getImgBase64ReadsFileInsideWorkingDirectory() throws Exception {
        Path dir = Paths.get(System.getProperty("user.dir"), "target");
        Files.createDirectories(dir);
        Path f = Files.createTempFile(dir, "rem-pt-", ".txt");
        try {
            Files.write(f, MARKER.getBytes(StandardCharsets.UTF_8));
            String rel = "target/" + f.getFileName();
            String expected = new String(Base64.encodeBase64(MARKER.getBytes(StandardCharsets.UTF_8)));
            assertEquals(expected, new PathTraversal().getImgBase64(rel));
        } finally {
            Files.deleteIfExists(f);
        }
    }

    @Test
    public void getImgBase64ReportsMissingFile() throws Exception {
        assertEquals("File doesn't exist or is not a file.",
                new PathTraversal().getImgBase64("target/does-not-exist-" + UUID.randomUUID()));
    }

    // ---- FileUpload controller ----

    private static byte[] png() throws IOException {
        BufferedImage img = new BufferedImage(2, 2, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ImageIO.write(img, "png", bos);
        return bos.toByteArray();
    }

    @Test
    public void uploadPictureConfinesTraversalNameToUploadFolder() throws Exception {
        String name = "rem-" + UUID.randomUUID() + ".png";
        File inside = new File("/tmp/" + name);
        File escaped = new File("/" + name);
        try {
            MockMultipartFile mf = new MockMultipartFile("file", "../../" + name, "image/png", png());
            String result = new FileUpload().uploadPicture(mf);
            assertTrue(result, result.startsWith("You successfully uploaded"));
            assertFalse("must not escape upload folder", escaped.exists());
            assertTrue("stored inside upload folder", inside.exists());
        } finally {
            inside.delete();
            escaped.delete();
        }
    }

    @Test
    public void uploadPictureRejectsNameWithoutBaseName() throws Exception {
        MockMultipartFile mf = new MockMultipartFile("file", "../", "image/png", png());
        assertEquals("Upload failed. Illeagl picture.", new FileUpload().uploadPicture(mf));
    }

    @Test
    public void uploadPictureAcceptsLegitPicture() throws Exception {
        String name = "rem-" + UUID.randomUUID() + ".png";
        File stored = new File("/tmp/" + name);
        try {
            MockMultipartFile mf = new MockMultipartFile("file", name, "image/png", png());
            String result = new FileUpload().uploadPicture(mf);
            assertEquals("You successfully uploaded '/tmp/" + name + "'", result);
            assertTrue(stored.exists());
        } finally {
            stored.delete();
        }
    }

    @Test
    public void singleFileUploadConfinesTraversalName() throws Exception {
        String name = "rem-" + UUID.randomUUID() + ".txt";
        File inside = new File("/tmp/" + name);
        File escaped = new File("/" + name);
        try {
            RedirectAttributes ra = new RedirectAttributesModelMap();
            MockMultipartFile mf = new MockMultipartFile("file", "../../" + name, "text/plain",
                    MARKER.getBytes(StandardCharsets.UTF_8));
            assertEquals("redirect:/file/status", new FileUpload().singleFileUpload(mf, ra));
            assertFalse(escaped.exists());
            assertTrue(inside.exists());
        } finally {
            inside.delete();
            escaped.delete();
        }
    }
}
