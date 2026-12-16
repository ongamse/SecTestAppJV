package org.joychou.controller;

import org.apache.commons.codec.binary.Base64;
import org.joychou.security.SecurityUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;

@RestController
public class PathTraversal {

    protected final Logger logger = LoggerFactory.getLogger(this.getClass());

    // Only files below this directory can be read (same folder the upload controller writes to)
    private static final String BASE_DIR = "/tmp/";

    /**
     * http://localhost:8080/path_traversal/vul?filepath=../../../../../etc/passwd
     */
    @GetMapping("/path_traversal/vul")
    public String getImage(String filepath) throws IOException {
        return getImgBase64(filepath);
    }

    @GetMapping("/path_traversal/sec")
    public String getImageSec(String filepath) throws IOException {
        if (SecurityUtil.pathFilter(filepath) == null) {
            logger.info("Illegal file path: " + filepath);
            return "Bad boy. Illegal file path.";
        }
        return getImgBase64(filepath);
    }

    private String getImgBase64(String imgFile) throws IOException {

        logger.info("Working directory: " + System.getProperty("user.dir"));
        logger.info("File path: " + imgFile);

        Path resolved = resolveInsideBaseDir(imgFile);
        if (resolved == null) {
            return "File doesn't exist or is not a file.";
        }
        if (Files.isRegularFile(resolved)) {
            byte[] data = Files.readAllBytes(resolved);
            return new String(Base64.encodeBase64(data));
        } else {
            return "File doesn't exist or is not a file.";
        }
    }

    /**
     * Canonicalize (resolving symlinks) the requested path and make sure it stays inside BASE_DIR.
     * Relative paths are resolved against BASE_DIR. Returns null if the path is invalid,
     * does not exist or escapes BASE_DIR.
     */
    private static Path resolveInsideBaseDir(String imgFile) {
        if (imgFile == null || imgFile.indexOf('\0') != -1) {
            return null;
        }
        try {
            Path base = Paths.get(BASE_DIR).toRealPath();
            Path target = base.resolve(imgFile).normalize().toRealPath();
            return target.startsWith(base) ? target : null;
        } catch (IOException | InvalidPathException e) {
            return null;
        }
    }

    public static void main(String[] argv) throws IOException {
        String aa = new String(Files.readAllBytes(Paths.get("pom.xml")), StandardCharsets.UTF_8);
        System.out.println(aa);
    }
}