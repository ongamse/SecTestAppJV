package org.joychou.RMI;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class RemediationRmiTest {

    private static final String REGISTRY = "sun.rmi.registry.registryFilter";
    private static final String DGC = "sun.rmi.transport.dgcFilter";

    private String oldRegistry;
    private String oldDgc;

    @Before
    public void save() {
        oldRegistry = System.getProperty(REGISTRY);
        oldDgc = System.getProperty(DGC);
    }

    @After
    public void restore() {
        restore(REGISTRY, oldRegistry);
        restore(DGC, oldDgc);
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }

    @Test
    public void registryAndDgcRejectEverythingNotAllowlisted() {
        Server.configureSerialFilters();
        String registry = System.getProperty(REGISTRY);
        String dgc = System.getProperty(DGC);
        assertNotNull(registry);
        assertNotNull(dgc);
        assertTrue(registry.endsWith(";!*"));
        assertTrue(dgc.endsWith(";!*"));
        // gadget carriers are not on the allowlist
        assertTrue(!registry.contains("org.apache.commons") && !registry.contains("javax.management"));
    }

    @Test
    public void registryFilterStillAllowsLegitimateHelloBinding() {
        Server.configureSerialFilters();
        String registry = System.getProperty(REGISTRY);
        assertTrue(registry.contains("java.lang.String"));
        assertTrue(registry.contains("java.rmi.server.RemoteObjectInvocationHandler"));
        assertTrue(registry.contains("java.lang.reflect.Proxy"));
        assertTrue(registry.contains("org.joychou.RMI.Hello"));
        assertEquals("Hello Word!", new Server().sayHello());
    }
}
