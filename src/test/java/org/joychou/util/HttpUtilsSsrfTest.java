package org.joychou.util;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class HttpUtilsSsrfTest {

    private static final String BLOCKED = "[-] SSRF check failed";

    @Test
    public void nonHttpSchemeIsRejected() {
        assertEquals(BLOCKED, HttpUtils.HttpURLConnection("file:///etc/passwd"));
        assertEquals(BLOCKED, HttpUtils.URLConnection("file:///etc/passwd"));
        assertEquals(BLOCKED, HttpUtils.HttpAsyncClients("file:///etc/passwd"));
    }

    @Test
    public void malformedUrlIsRejected() {
        assertEquals(BLOCKED, HttpUtils.HttpURLConnection("http://"));
        assertEquals(BLOCKED, HttpUtils.HttpURLConnection(null));
    }
}
