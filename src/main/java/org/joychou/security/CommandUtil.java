package org.joychou.security;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Turns an untrusted command line into a safe argv array (never passed to a shell).
 * Only allowlisted bare command names are accepted and every argument must match a
 * strict character set, so shell metacharacters, quotes and whitespace tricks are rejected.
 */
public class CommandUtil {

    private static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(new HashSet<String>(
            Arrays.asList("whoami", "id", "pwd", "date", "uname", "hostname", "ls")));

    private static final Pattern ARG_PATTERN = Pattern.compile("^[a-zA-Z0-9_./=:-]+$");

    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$");

    private CommandUtil() {
    }

    /**
     * @param cmdLine untrusted command line, e.g. "ls -la /tmp"
     * @return argv array, or null if the command or any argument is not allowed
     */
    public static String[] parseAllowed(String cmdLine) {
        if (cmdLine == null) {
            return null;
        }
        String trimmed = cmdLine.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String[] argv = trimmed.split("[ \\t]+");
        if (!ALLOWED_COMMANDS.contains(argv[0])) {
            return null;
        }
        for (int i = 1; i < argv.length; i++) {
            if (!ARG_PATTERN.matcher(argv[i]).matches()) {
                return null;
            }
        }
        return argv;
    }

    /**
     * @param path untrusted file path
     * @return true if the path only has safe characters and cannot be parsed as an option
     */
    public static boolean isSafePathArg(String path) {
        return path != null && ARG_PATTERN.matcher(path).matches() && path.charAt(0) != '-';
    }

    /**
     * @param host untrusted host[:port]
     * @return true if it is a plain host name / IPv4 with optional port (no leading dash, no metacharacters)
     */
    public static boolean isSafeHost(String host) {
        return host != null && HOST_PATTERN.matcher(host).matches();
    }
}
