package org.joychou.controller;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationPathTraversalTest {

    @Test
    public void uploadNameTraversalIsStripped() {
        assertNull(FileUpload.sanitizeFileName(".."));
        assertNull(FileUpload.sanitizeFileName(""));
        assertNull(FileUpload.sanitizeFileName(null));
        assertEquals("passwd", FileUpload.sanitizeFileName("../../etc/passwd"));
        assertEquals("evil.jsp", FileUpload.sanitizeFileName("..\\..\\evil.jsp"));
    }

    @Test
    public void uploadPathStaysInsideUploadFolder() {
        Path base = Paths.get("/tmp/").toAbsolutePath().normalize();
        Path p = FileUpload.resolveUploadPath("../../etc/passwd");
        assertNotNull(p);
        assertEquals(base.resolve("passwd"), p);
        assertNull(FileUpload.resolveUploadPath("../"));
    }

    @Test
    public void legitimateUploadNameStillWorks() {
        Path p = FileUpload.resolveUploadPath("photo.png");
        assertEquals(Paths.get("/tmp/").toAbsolutePath().normalize().resolve("photo.png"), p);
    }

    @Test
    public void readPathOutsideWorkingDirIsRejected() {
        assertNull(PathTraversal.resolveInsideBase("../../../../../etc/passwd"));
        assertNull(PathTraversal.resolveInsideBase("/etc/passwd"));
        assertNull(PathTraversal.resolveInsideBase(null));
    }

    @Test
    public void readPathInsideWorkingDirStillWorks() throws Exception {
        Path p = PathTraversal.resolveInsideBase("pom.xml");
        assertNotNull(p);
        assertTrue(Files.isRegularFile(p));
        assertTrue(new File(System.getProperty("user.dir")).exists());
    }
}
