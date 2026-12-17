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

    @Test(expected = IOException.class)
    public void loopbackUrlIsRejected() throws IOException {
        HttpUtils.requirePublicHttpUrl("http://127.0.0.1:8080/admin");
    }

    @Test(expected = IOException.class)
    public void cloudMetadataUrlIsRejected() throws IOException {
        HttpUtils.requirePublicHttpUrl("http://169.254.169.254/latest/meta-data/");
    }

    @Test(expected = IOException.class)
    public void siteLocalUrlIsRejected() throws IOException {
        HttpUtils.requirePublicHttpUrl("http://10.0.0.5/");
    }

    @Test(expected = IOException.class)
    public void ipv6LoopbackUrlIsRejected() throws IOException {
        HttpUtils.requirePublicHttpUrl("http://[::1]/");
    }

    @Test(expected = IOException.class)
    public void fileSchemeIsRejectedByPublicCheck() throws IOException {
        HttpUtils.requirePublicHttpUrl("file:///etc/passwd");
    }

    @Test
    public void publicIpUrlIsAccepted() throws IOException {
        assertEquals("93.184.216.34", HttpUtils.requirePublicHttpUrl("http://93.184.216.34/a.png").getHost());
    }

    @Test
    public void publicHelpersDoNotRequestInternalUrls() {
        // the request helpers must refuse internal targets before opening any connection
        assertEquals(true, HttpUtils.URLConnection("http://127.0.0.1:1/").contains("not allowed"));
        assertEquals(true, HttpUtils.HttpURLConnection("http://169.254.169.254/").contains("not allowed"));
        assertEquals(true, HttpUtils.request("http://127.0.0.1:1/").contains("not allowed"));
        assertEquals(true, HttpUtils.httpClient("http://10.0.0.1/").contains("not allowed"));
        assertEquals(true, HttpUtils.Jsoup("http://127.0.0.1:1/").contains("not allowed"));
        assertEquals(true, HttpUtils.HttpAsyncClients("http://127.0.0.1:1/").contains("not allowed"));
        assertEquals(true, HttpUtils.commonHttpClient("http://127.0.0.1:1/").contains("not allowed"));
    }
}
