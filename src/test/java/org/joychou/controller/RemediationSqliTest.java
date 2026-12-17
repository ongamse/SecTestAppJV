package org.joychou.controller;

import org.apache.ibatis.annotations.Select;
import org.joychou.mapper.UserMapper;
import org.junit.Test;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Scanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationSqliTest {

    @Test
    public void annotationQueryBindsUsername() throws Exception {
        Method m = UserMapper.class.getMethod("findByUserNameVuln01", String.class);
        String sql = m.getAnnotation(Select.class).value()[0];
        assertFalse(sql, sql.contains("${"));
        assertTrue(sql, sql.contains("#{username}"));
    }

    @Test
    public void likeQueryBindsParameter() throws Exception {
        String xml = readMapperXml();
        assertFalse(xml.contains("${_parameter}"));
        assertTrue(xml.contains("#{_parameter}"));
    }

    @Test
    public void orderByRejectsInjection() {
        assertNull(SQLI.orderByColumn("id desc--"));
        assertNull(SQLI.orderByColumn("(select sleep(5))"));
        assertNull(SQLI.orderByColumn(null));
    }

    @Test
    public void orderByAllowsKnownColumns() {
        assertEquals("id", SQLI.orderByColumn("id"));
        assertEquals("username", SQLI.orderByColumn("username"));
    }

    private static String readMapperXml() throws Exception {
        try (InputStream in = RemediationSqliTest.class.getResourceAsStream("/mapper/UserMapper.xml");
             Scanner sc = new Scanner(in, StandardCharsets.UTF_8.name())) {
            return sc.useDelimiter("\\A").next();
        }
    }
}
