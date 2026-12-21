package org.joychou.security;

import org.junit.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.InputStream;
import java.util.Properties;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class RemediationSecretsTest {

    private static Properties load() throws Exception {
        Properties props = new Properties();
        try (InputStream in = new ClassPathResource("application.properties").getInputStream()) {
            props.load(in);
        }
        return props;
    }

    @Test
    public void datasourcePasswordIsNotHardcoded() throws Exception {
        String value = load().getProperty("spring.datasource.password");
        assertEquals("${DB_PASSWORD}", value);
    }

    @Test
    public void accessKeysAreNotHardcoded() throws Exception {
        Properties props = load();
        for (String key : new String[]{"jsc.accessKey.id", "jsc.accessKey.secret"}) {
            String value = props.getProperty(key).trim();
            assertTrue(key + " must come from the environment",
                    value.startsWith("${") && value.endsWith("}"));
        }
    }

    @Test
    public void legitimateNonSecretSettingsStillPresent() throws Exception {
        Properties props = load();
        assertEquals("root", props.getProperty("spring.datasource.username"));
        assertEquals("com.mysql.cj.jdbc.Driver", props.getProperty("spring.datasource.driver-class-name"));
    }
}
