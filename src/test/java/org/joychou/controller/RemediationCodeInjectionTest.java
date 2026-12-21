package org.joychou.controller;

import org.joychou.config.TomcatFilterMemShell;
import org.joychou.security.SecurityUtil;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.springframework.expression.EvaluationException;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationCodeInjectionTest {

    private static final String DENIED = "Bad boy. I got u.";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private Object oldSafeDomains;
    private Object oldBlockDomains;

    @Before
    public void setSafeDomains() {
        oldSafeDomains = ReflectionTestUtils.getField(org.joychou.config.WebConfig.class, "safeDomains");
        oldBlockDomains = ReflectionTestUtils.getField(org.joychou.config.WebConfig.class, "blockDomains");
        ReflectionTestUtils.setField(org.joychou.config.WebConfig.class, "safeDomains",
                new ArrayList<>(Arrays.asList("joychou.org", "localhost")));
        ReflectionTestUtils.setField(org.joychou.config.WebConfig.class, "blockDomains", new ArrayList<String>());
    }

    @After
    public void restoreSafeDomains() {
        ReflectionTestUtils.setField(org.joychou.config.WebConfig.class, "safeDomains", oldSafeDomains);
        ReflectionTestUtils.setField(org.joychou.config.WebConfig.class, "blockDomains", oldBlockDomains);
    }

    private File marker() {
        return new File(tmp.getRoot(), "pwned");
    }

    // ---- SecurityUtil helpers ----

    @Test
    public void parseAllowedCommandRejectsShellMetaAndUnknownPrograms() {
        String[] bad = {null, "", "   ", "rm -rf /", "sh -c id", "/bin/sh -c id", "whoami;id", "whoami && id",
                "echo $(id)", "echo `id`", "echo a|id", "echo a>b", "echo 'a'", "echo \"a\"", "ls ../$HOME",
                "curl http://evil"};
        for (String cmd : bad) {
            assertNull("must be rejected: " + cmd, SecurityUtil.parseAllowedCommand(cmd));
        }
    }

    @Test
    public void parseAllowedCommandSplitsLegitCommands() {
        assertArrayEquals(new String[]{"whoami"}, SecurityUtil.parseAllowedCommand("whoami"));
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.parseAllowedCommand(" ls  -la /tmp "));
    }

    @Test
    public void hostFilterOnlyAcceptsPlainHosts() {
        assertEquals("localhost:8080", SecurityUtil.hostFilter("localhost:8080"));
        assertEquals("joychou.org", SecurityUtil.hostFilter("joychou.org"));
        String[] bad = {null, "", "a;id", "a b", "-o/tmp/x", "a$(id)", "a`id`", "a|id", "a&id", "a\nb"};
        for (String h : bad) {
            assertNull("must be rejected: " + h, SecurityUtil.hostFilter(h));
        }
    }

    @Test
    public void checkScriptUrlRejectsBreakoutsAndUnknownHosts() {
        String[] bad = {null, "", "javascript:alert(1)", "file:///etc/passwd", "http://evil.example/a.js",
                "http://joychou.org/a.js\");java.lang.Runtime.getRuntime().exec(\"id\");//",
                "http://joychou.org/a.js\")", "http://joychou.org/a b.js", "http://joychou.org/a.js\n"};
        for (String u : bad) {
            assertNull("must be rejected: " + u, SecurityUtil.checkScriptURL(u));
        }
        assertEquals("https://test.joychou.org/a.js?x=1", SecurityUtil.checkScriptURL("https://test.joychou.org/a.js?x=1"));
    }

    // ---- Rce controller ----

    @Test
    public void runtimeExecRejectsInjection() throws Exception {
        Rce rce = new Rce();
        assertEquals(DENIED, rce.CommandExec("echo a; touch " + marker()));
        assertEquals(DENIED, rce.CommandExec("touch " + marker()));
        assertEquals(DENIED, rce.CommandExec("sh -c id"));
        assertFalse(marker().exists());
    }

    @Test
    public void runtimeExecStillRunsAllowedCommand() {
        assertEquals("hello", new Rce().CommandExec("echo hello"));
    }

    @Test
    public void processBuilderRejectsInjection() throws Exception {
        Rce rce = new Rce();
        assertEquals(DENIED, rce.processBuilder("echo a && touch " + marker()));
        assertEquals(DENIED, rce.processBuilder("echo $(touch " + marker() + ")"));
        assertFalse(marker().exists());
    }

    @Test
    public void processBuilderStillRunsAllowedCommand() {
        assertEquals("hello", new Rce().processBuilder("echo hello"));
    }

    @Test
    public void jsEngineRejectsScriptBreakoutAndForeignUrls() throws Exception {
        Rce rce = new Rce();
        String[] bad = {
                "http://joychou.org/a.js\");java.lang.Runtime.getRuntime().exec(\"touch " + marker() + "\");//",
                "http://evil.example/a.js", "javascript:1", null};
        for (String u : bad) {
            try {
                rce.jsEngine(u);
                fail("must be rejected: " + u);
            } catch (IllegalArgumentException expected) {
                assertEquals("Illegal js url", expected.getMessage());
            }
        }
        assertFalse(marker().exists());
    }

    // ---- SpEL controller ----

    @Test
    public void spelRejectsTypeReferencesMethodCallsAndConstructors() {
        SpEL spel = new SpEL();
        String[] bad = {
                "T(java.lang.Runtime).getRuntime().exec('touch " + marker() + "')",
                "new java.lang.ProcessBuilder('touch','" + marker() + "').start()",
                "'a'.getClass()", "'abc'.length()", "@someBean"};
        for (String exp : bad) {
            try {
                spel.rce(exp);
                fail("must be rejected: " + exp);
            } catch (EvaluationException expected) {
                // blocked by restricted evaluation context
            }
        }
        assertFalse(marker().exists());
    }

    @Test
    public void spelStillEvaluatesLiteralsAndOperators() {
        SpEL spel = new SpEL();
        assertEquals("2", spel.rce("1+1"));
        assertEquals("ab", spel.rce("'a' + 'b'"));
        assertEquals("true", spel.rce("3 > 2 and 1 == 1"));
    }

    // ---- CommandInject controller ----

    @Test
    public void codeInjectRejectsShellMeta() throws Exception {
        CommandInject c = new CommandInject();
        assertEquals(DENIED, c.codeInject(tmp.getRoot().getAbsolutePath() + ";touch " + marker()));
        assertEquals(DENIED, c.codeInject("/tmp && touch " + marker()));
        assertEquals(DENIED, c.codeInject("$(touch " + marker() + ")"));
        assertEquals(DENIED, c.codeInject(null));
        assertFalse(marker().exists());
    }

    @Test
    public void codeInjectStillListsDirectory() throws Exception {
        tmp.newFile("listed-file.txt");
        String out = new CommandInject().codeInject(tmp.getRoot().getAbsolutePath());
        assertTrue(out, out.contains("listed-file.txt"));
    }

    @Test
    public void codeInjectHostRejectsHostHeaderInjection() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("host", "hacked;touch " + marker());
        assertEquals(DENIED, new CommandInject().codeInjectHost(req));
        MockHttpServletRequest req2 = new MockHttpServletRequest();
        req2.addHeader("host", "$(touch " + marker() + ")");
        assertEquals(DENIED, new CommandInject().codeInjectHost(req2));
        assertFalse(marker().exists());
    }

    // ---- Tomcat filter ----

    @Test
    public void filterRejectsInjectedCommand() throws Exception {
        TomcatFilterMemShell filter = new TomcatFilterMemShell();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("cmd_", "echo a; touch " + marker());
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, new MockFilterChain());
        assertEquals(DENIED, resp.getContentAsString());
        assertFalse(marker().exists());
    }

    @Test
    public void filterStillRunsAllowedCommandAndPassesThroughOtherRequests() throws Exception {
        TomcatFilterMemShell filter = new TomcatFilterMemShell();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("cmd_", "echo hi");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, new MockFilterChain());
        assertEquals("hi\n", resp.getContentAsString());

        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(new MockHttpServletRequest(), new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest());
    }
}
