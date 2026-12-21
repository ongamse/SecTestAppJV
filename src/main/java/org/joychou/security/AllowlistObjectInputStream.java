package org.joychou.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * ObjectInputStream that only resolves classes on an explicit allowlist.
 * Everything else is rejected in resolveClass, before the class is loaded or
 * instantiated, so gadget chains (e.g. Commons-Collections) can not be reached.
 */
public class AllowlistObjectInputStream extends ObjectInputStream {

    protected final Logger logger = LoggerFactory.getLogger(AllowlistObjectInputStream.class);

    /** Classes accepted by default for untrusted (cookie) data. */
    private static final Set<String> DEFAULT_ALLOWED = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "org.joychou.dao.User",
            "java.lang.String",
            "java.lang.Number",
            "java.lang.Integer",
            "java.lang.Long",
            "java.lang.Boolean"
    )));

    private final Set<String> allowed;

    public AllowlistObjectInputStream(InputStream inputStream) throws IOException {
        this(inputStream, DEFAULT_ALLOWED);
    }

    public AllowlistObjectInputStream(InputStream inputStream, Set<String> allowedClasses) throws IOException {
        super(inputStream);
        this.allowed = allowedClasses;
    }

    @Override
    protected Class<?> resolveClass(final ObjectStreamClass desc)
            throws IOException, ClassNotFoundException {
        String className = desc.getName();

        // array descriptors look like "[B", "[[I" or "[Lcom.foo.Bar;": check the component type
        String component = className;
        while (component.startsWith("[")) {
            component = component.substring(1);
        }
        boolean isArray = component.length() != className.length();
        if (isArray) {
            if (component.length() == 1) {
                // primitive array component (B, I, J, ...)
                return super.resolveClass(desc);
            }
            if (component.startsWith("L") && component.endsWith(";")) {
                component = component.substring(1, component.length() - 1);
            }
        }

        if (!allowed.contains(component)) {
            logger.info("Rejected deserialize class name: " + className);
            throw new InvalidClassException("Unauthorized deserialization attempt", className);
        }

        return super.resolveClass(desc);
    }
}
