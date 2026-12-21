package org.joychou.config;

import org.junit.Test;

import java.io.InputStream;
import java.util.Properties;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class RemediationSecretsTest {

    private Properties load() throws Exception {
        Properties props = new Properties();
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("application.properties")) {
            assertNotNull(in);
            props.load(in);
        }
        return props;
    }

    private void assertEnvPlaceholder(Properties props, String key) {
        String value = props.getProperty(key);
        assertNotNull(key + " must be defined", value);
        value = value.trim();
        // Must be a "${ENV_VAR:}" placeholder with an empty (non-secret) default.
        assertTrue(key + " must be loaded from the environment", value.startsWith("${") && value.endsWith(":}"));
    }

    @Test
    public void credentialsAreLoadedFromEnvironment() throws Exception {
        Properties props = load();
        assertEnvPlaceholder(props, "spring.datasource.password");
        assertEnvPlaceholder(props, "jsc.accessKey.id");
        assertEnvPlaceholder(props, "jsc.accessKey.secret");
    }
}
