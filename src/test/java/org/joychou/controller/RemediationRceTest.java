package org.joychou.controller;

import org.joychou.security.SecurityUtil;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationRceTest {

    private static final String REJECTED = "Bad boy. I got u.";

    @Test
    public void safeCommandRejectsShellMetacharactersAndUnknownBinaries() {
        assertNull(SecurityUtil.safeCommand(null));
        assertNull(SecurityUtil.safeCommand(""));
        assertNull(SecurityUtil.safeCommand("whoami; id"));
        assertNull(SecurityUtil.safeCommand("ls /tmp && cat /etc/passwd"));
        assertNull(SecurityUtil.safeCommand("ls `id`"));
        assertNull(SecurityUtil.safeCommand("ls $(id)"));
        assertNull(SecurityUtil.safeCommand("sh -c id"));
        assertNull(SecurityUtil.safeCommand("open -a Calculator"));
        assertNull(SecurityUtil.safeCommand("/bin/sh"));
    }

    @Test
    public void safeCommandAllowsPlainAllowlistedCommands() {
        assertArrayEquals(new String[]{"whoami"}, SecurityUtil.safeCommand("whoami"));
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.safeCommand("ls -la /tmp"));
    }

    @Test
    public void runtimeExecAndProcessBuilderRejectInjection() {
        Rce rce = new Rce();
        assertEquals(REJECTED, rce.CommandExec("whoami; id"));
        assertEquals(REJECTED, rce.processBuilder("whoami | id"));
        assertEquals(REJECTED, rce.CommandExec("touch /tmp/x"));
    }

    @Test
    public void groovyRejectsCodeExecution() {
        Rce rce = new Rce();
        assertEquals(REJECTED, rce.groovyshell("\"open -a Calculator\".execute()"));
        assertEquals(REJECTED, rce.groovyshell("Runtime.getRuntime().exec('id')"));
        assertEquals(REJECTED, rce.groovyshell("java.lang.Runtime.getRuntime().exec('id')"));
        assertEquals(REJECTED, rce.groovyshell("import java.io.File; new File('/tmp/x').text"));
        assertEquals(REJECTED, rce.groovyshell("{ -> 1 }()"));
        assertEquals(REJECTED, rce.groovyshell(null));
    }

    @Test
    public void groovyStillEvaluatesArithmetic() {
        assertEquals(3, Rce.evalGroovyExpression("1 + 2"));
        assertEquals("6", new Rce().groovyshell("2 * 3"));
    }

    @Test
    public void jsEngineRejectsUntrustedUrls() throws Exception {
        Rce rce = new Rce();
        assertEquals(REJECTED, rce.jsEngine(null));
        assertEquals(REJECTED, rce.jsEngine("file:///tmp/x.js"));
        assertEquals(REJECTED, rce.jsEngine("\"); java.lang.Runtime.getRuntime().exec(\"id\"); load(\""));
    }

    @Test
    public void spelRejectsTypeReferencesAndMethodCalls() {
        SpEL spel = new SpEL();
        assertEquals(REJECTED, spel.rce("T(java.lang.Runtime).getRuntime().exec(\"id\")"));
        assertEquals(REJECTED, spel.rce("new java.lang.ProcessBuilder('id').start()"));
        assertEquals(REJECTED, spel.rce("'a'.getClass().forName('java.lang.Runtime')"));
    }

    @Test
    public void spelStillEvaluatesLiteralsAndOperators() {
        SpEL spel = new SpEL();
        assertEquals("3", spel.rce("1 + 2"));
        assertEquals("hello world", spel.rce("'hello' + ' world'"));
    }

    @Test
    public void commandInjectRejectsShellInjection() throws Exception {
        CommandInject ci = new CommandInject();
        assertEquals(REJECTED, ci.codeInject("/tmp;cat /etc/passwd"));
        assertEquals(REJECTED, ci.codeInject("/tmp && id"));
        assertEquals(REJECTED, ci.codeInject("$(id)"));
        assertEquals(REJECTED, ci.codeInject(null));

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("host", "hacked by joychou;cat /etc/passwd");
        assertEquals(REJECTED, ci.codeInjectHost(request));
        request = new MockHttpServletRequest();
        request.addHeader("host", "localhost;id");
        assertEquals(REJECTED, ci.codeInjectHost(request));
    }

    @Test
    public void commandInjectStillListsDirectories() throws Exception {
        String out = new CommandInject().codeInject("/");
        assertNotNull(out);
        assertTrue(out.contains("tmp") || out.contains("etc"));
    }
}
