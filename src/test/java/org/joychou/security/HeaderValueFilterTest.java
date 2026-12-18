package org.joychou.security;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class HeaderValueFilterTest {

    @Test
    public void plainValuesPassThrough() {
        assertEquals("http://www.baidu.com/a?b=c", SecurityUtil.headerValueFilter("http://www.baidu.com/a?b=c"));
        assertEquals("a\tb", SecurityUtil.headerValueFilter("a\tb"));
        assertEquals("", SecurityUtil.headerValueFilter(""));
    }

    @Test
    public void crlfAndControlCharactersAreRejected() {
        assertNull(SecurityUtil.headerValueFilter("x\r\nSet-Cookie: a=b"));
        assertNull(SecurityUtil.headerValueFilter("x\nInjected: 1"));
        assertNull(SecurityUtil.headerValueFilter("x\ry"));
        assertNull(SecurityUtil.headerValueFilter("x\u0000y"));
        assertNull(SecurityUtil.headerValueFilter(null));
    }
}
