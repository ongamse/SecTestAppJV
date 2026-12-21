package org.joychou.controller;

import org.joychou.dao.User;
import org.joychou.mapper.UserMapper;
import org.junit.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationSqliTest {

    @Test
    public void maliciousSortColumnIsRejected() {
        assertNull(SQLI.allowedSortColumn("id desc--"));
        assertNull(SQLI.allowedSortColumn("(select sleep(5))"));
        assertNull(SQLI.allowedSortColumn(null));
    }

    @Test
    public void legitimateSortColumnStillWorks() {
        assertEquals("id", SQLI.allowedSortColumn("id"));
        assertEquals("username", SQLI.allowedSortColumn("USERNAME"));
    }

    @Test
    public void controllerPassesOnlyAllowlistedSortToMapper() {
        final List<String> seen = new ArrayList<String>();
        UserMapper mapper = (UserMapper) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[]{UserMapper.class},
                (proxy, method, args) -> {
                    seen.add((String) args[0]);
                    return new ArrayList<User>();
                });
        SQLI controller = new SQLI();
        ReflectionTestUtils.setField(controller, "userMapper", mapper);

        controller.mybatisVuln03("id desc--");
        controller.mybatisVuln03("id");

        assertNull(seen.get(0));
        assertEquals("id", seen.get(1));
    }
}
