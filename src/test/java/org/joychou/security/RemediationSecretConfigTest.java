package org.joychou.security;

import org.junit.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.InputStream;
import java.util.Properties;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class RemediationSecretConfigTest {

    private static Properties load() throws Exception {
        Properties props = new Properties();
        try (InputStream in = new ClassPathResource("application.properties").getInputStream()) {
            props.load(in);
        }
        return props;
    }

    private static void assertEnvPlaceholder(Properties props, String key) {
        String value = props.getProperty(key);
        assertTrue(key + " must be loaded from the environment",
                value != null && value.trim().startsWith("${") && value.trim().endsWith(":}"));
    }

    @Test
    public void credentialsAreNotHardCoded() throws Exception {
        Properties props = load();
        assertEnvPlaceholder(props, "spring.datasource.password");
        assertEnvPlaceholder(props, "jsc.accessKey.id");
        assertEnvPlaceholder(props, "jsc.accessKey.secret");
    }

    @Test
    public void nonSecretConfigStillLoads() throws Exception {
        assertEquals("root", load().getProperty("spring.datasource.username"));
    }
}
