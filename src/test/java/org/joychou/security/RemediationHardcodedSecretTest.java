package org.joychou.security;

import org.junit.Test;

import java.io.InputStream;
import java.util.Properties;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

public class RemediationHardcodedSecretTest {

    private static Properties load() throws Exception {
        Properties props = new Properties();
        try (InputStream in = RemediationHardcodedSecretTest.class.getClassLoader()
                .getResourceAsStream("application.properties")) {
            assertNotNull("application.properties must be on the classpath", in);
            props.load(in);
        }
        return props;
    }

    @Test
    public void datasourcePasswordComesFromEnvironment() throws Exception {
        assertEquals("${JSC_DB_PASSWORD:}", load().getProperty("spring.datasource.password"));
    }

    @Test
    public void accessKeyComesFromEnvironment() throws Exception {
        Properties props = load();
        assertEquals("${JSC_ACCESS_KEY_ID:}", props.getProperty("jsc.accessKey.id"));
        assertEquals("${JSC_ACCESS_KEY_SECRET:}", props.getProperty("jsc.accessKey.secret"));
    }
}
