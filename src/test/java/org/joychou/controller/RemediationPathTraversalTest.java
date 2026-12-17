package org.joychou.controller;

import org.junit.Test;

import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationPathTraversalTest {

    @Test
    public void uploadRejectsTraversalNames() {
        assertNull(FileUpload.resolveUploadPath("../etc/cron.d/x.jpg"));
        assertNull(FileUpload.resolveUploadPath("../../x.png"));
        assertNull(FileUpload.resolveUploadPath("a/../../x.png"));
        assertNull(FileUpload.resolveUploadPath("/etc/passwd"));
        assertNull(FileUpload.resolveUploadPath("..\\x.png"));
        assertNull(FileUpload.resolveUploadPath(".."));
        assertNull(FileUpload.resolveUploadPath(""));
        assertNull(FileUpload.resolveUploadPath(null));
    }

    @Test
    public void uploadAllowsPlainNames() {
        Path p = FileUpload.resolveUploadPath("photo.png");
        assertNotNull(p);
        assertEquals("photo.png", p.getFileName().toString());
        assertEquals(Paths.get("/tmp/").toAbsolutePath().normalize(), p.getParent());
    }

    @Test
    public void readRejectsTraversal() throws Exception {
        assertNull(PathTraversal.resolveInsideBase("../../../../../etc/passwd"));
        assertNull(PathTraversal.resolveInsideBase("/etc/passwd"));
        assertNull(PathTraversal.resolveInsideBase("src/../../outside"));
        assertNull(PathTraversal.resolveInsideBase(null));
    }

    @Test
    public void readAllowsFileInsideWorkingDirectory() throws Exception {
        Path p = PathTraversal.resolveInsideBase("pom.xml");
        assertNotNull(p);
        assertTrue(p.startsWith(Paths.get(System.getProperty("user.dir")).toRealPath()));
    }
}
