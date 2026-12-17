package org.joychou.controller;

import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

public class PathTraversalTest {

    @Test
    public void parentTraversalIsRejected() throws IOException {
        assertEquals("Illegal file path.", new PathTraversal().getImage("../../../../../etc/passwd"));
    }

    @Test
    public void absolutePathOutsideBaseIsRejected() throws IOException {
        assertEquals("Illegal file path.", new PathTraversal().getImage("/etc/passwd"));
    }

    @Test
    public void fileInsideWorkingDirectoryIsServed() throws IOException {
        String result = new PathTraversal().getImage("pom.xml");
        assertNotEquals("Illegal file path.", result);
        assertNotEquals("File doesn't exist or is not a file.", result);
    }
}
