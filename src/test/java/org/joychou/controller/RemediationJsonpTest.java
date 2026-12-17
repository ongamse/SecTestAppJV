package org.joychou.controller;

import org.joychou.util.WebUtils;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationJsonpTest {

    @Test(expected = IllegalArgumentException.class)
    public void scriptPayloadCallbackIsRejected() {
        WebUtils.json2Jsonp("alert(document.cookie);foo", "{}");
    }

    @Test(expected = IllegalArgumentException.class)
    public void htmlPayloadCallbackIsRejected() {
        WebUtils.json2Jsonp("<script>alert(1)</script>", "{}");
    }

    @Test(expected = IllegalArgumentException.class)
    public void nullCallbackIsRejected() {
        WebUtils.json2Jsonp(null, "{}");
    }

    @Test
    public void invalidCallbacksAreNotValid() {
        assertFalse(WebUtils.isValidJsonpCallback(""));
        assertFalse(WebUtils.isValidJsonpCallback("a b"));
        assertFalse(WebUtils.isValidJsonpCallback("a;b"));
        assertFalse(WebUtils.isValidJsonpCallback("1abc"));
        assertFalse(WebUtils.isValidJsonpCallback("a.b."));
    }

    @Test
    public void plainIdentifierCallbackStillWorks() {
        assertTrue(WebUtils.isValidJsonpCallback("ns.cb_1"));
        assertEquals("test({\"a\":1})", WebUtils.json2Jsonp("test", "{\"a\":1}"));
        assertEquals("jQuery_1.cb({})", WebUtils.json2Jsonp("jQuery_1.cb", "{}"));
    }
}
