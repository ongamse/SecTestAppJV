package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AntObjectInputStreamAllowlistTest {

    @Test
    public void allowlistHandlesArrayDescriptors() {
        assertTrue(AntObjectInputStream.isAllowed("[B"));
        assertTrue(AntObjectInputStream.isAllowed("[Ljava.lang.String;"));
        assertFalse(AntObjectInputStream.isAllowed("[Ljava.util.HashMap;"));
        assertFalse(AntObjectInputStream.isAllowed("java.net.InetAddress"));
        assertFalse(AntObjectInputStream.isAllowed("org.apache.commons.collections.functors.InvokerTransformer"));
    }
}
