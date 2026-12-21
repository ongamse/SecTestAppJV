package org.joychou.controller;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationSstiTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void userInputIsNeverEvaluatedAsTemplate() {
        File marker = new File(tmp.getRoot(), "pwned");
        String payload = "#set($e=\"e\")$e.getClass().forName(\"java.lang.Runtime\").getMethod(\"getRuntime\",null)"
                + ".invoke(null,null).exec(\"touch " + marker + "\")";
        String out = SSTI.render(payload);
        assertTrue(out, out.contains(payload));
        assertFalse(marker.exists());
    }

    @Test
    public void directivesAndReferencesInInputStayLiteral() {
        String out = SSTI.render("$author #set($x=1)$x");
        assertTrue(out, out.contains("template: $author #set($x=1)$x"));
        assertFalse(out, out.contains("template: Elliot"));
    }

    @Test
    public void fixedTemplateStillRenders() {
        assertEquals("author: Elliot A., address: 217 E Broadway, phone: 555-1337, template: hello",
                SSTI.render("hello"));
        assertEquals("author: Elliot A., address: 217 E Broadway, phone: 555-1337, template: ",
                SSTI.render(null));
    }

    @Test
    public void endpointStillRuns() {
        new SSTI().velocity("hello");
    }
}
