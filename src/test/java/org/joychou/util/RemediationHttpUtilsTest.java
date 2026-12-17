package org.joychou.util;

import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;

public class RemediationHttpUtilsTest {

    @Test(expected = IOException.class)
    public void fileUrlIsRejected() throws IOException {
        HttpUtils.requireHttpUrl("file:///etc/passwd");
    }

    @Test(expected = IOException.class)
    public void jarUrlIsRejected() throws IOException {
        HttpUtils.requireHttpUrl("jar:file:///tmp/x.jar!/a.png");
    }

    @Test(expected = IOException.class)
    public void relativePathIsRejected() throws IOException {
        HttpUtils.requireHttpUrl("/etc/passwd");
    }

    @Test
    public void httpAndHttpsUrlsAreAccepted() throws IOException {
        assertEquals("http", HttpUtils.requireHttpUrl("http://example.com/a.png").getProtocol());
        assertEquals("https", HttpUtils.requireHttpUrl("https://example.com/a.png").getProtocol());
    }
}
