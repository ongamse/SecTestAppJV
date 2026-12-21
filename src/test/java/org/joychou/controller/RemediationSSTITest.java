package org.joychou.controller;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class RemediationSSTITest {

    @Test
    public void userInputIsNotEvaluatedAsTemplate() {
        String payload = "#set($e=\"e\")$e.getClass().forName(\"java.lang.Runtime\")";
        String out = SSTI.render(payload);
        assertTrue(out.contains(payload));
        assertTrue(out.contains("author: Elliot A."));
    }

    @Test
    public void velocityExpressionsInInputStayLiteral() {
        String out = SSTI.render("$author");
        assertTrue(out.startsWith("input: $author,"));
    }

    @Test
    public void legitimateInputStillRenders() {
        assertEquals("input: hello, author: Elliot A., address: 217 E Broadway, phone: 555-1337",
                SSTI.render("hello"));
    }
}
