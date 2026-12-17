package org.joychou.controller;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationSstiTest {

    @Test
    public void velocityDirectivesInInputAreNotEvaluated() {
        SSTI ssti = new SSTI();
        String payload = "#set($e=\"e\")$e.getClass().forName(\"java.lang.Runtime\")";
        String out = ssti.render(payload);
        assertTrue(out.endsWith("Input: " + payload));
        // Controller call must not throw nor execute anything
        ssti.velocity(payload);
    }

    @Test
    public void referencesInInputAreNotExpanded() {
        String out = new SSTI().render("$author ${phone}");
        assertTrue(out.endsWith("Input: $author ${phone}"));
        assertFalse(out.endsWith("Input: Elliot A. 555-1337"));
    }

    @Test
    public void legitimateInputStillRendersWithFixedTemplate() {
        assertEquals("Author: Elliot A., Address: 217 E Broadway, Phone: 555-1337, Input: hello",
                new SSTI().render("hello"));
        assertEquals("Author: Elliot A., Address: 217 E Broadway, Phone: 555-1337, Input: ",
                new SSTI().render(null));
    }
}
