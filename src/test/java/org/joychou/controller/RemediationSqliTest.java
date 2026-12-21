package org.joychou.controller;

import org.joychou.dao.User;
import org.joychou.mapper.UserMapper;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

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
                    if (method.getDeclaringClass() == Object.class) {
                        return objectMethod(proxy, method, args);
                    }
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

    /** Handles toString/hashCode/equals on the stub (e.g. when Spring formats the value for logging). */
    private static Object objectMethod(Object proxy, Method method, Object[] args) {
        switch (method.getName()) {
            case "toString":
                return "UserMapperStub";
            case "hashCode":
                return System.identityHashCode(proxy);
            case "equals":
                return proxy == args[0];
            default:
                return null;
        }
    }

    private static User user(int id, String name) {
        User u = new User();
        u.setId(id);
        u.setUsername(name);
        u.setPassword("secret-" + name);
        return u;
    }

    private static SQLI controllerWithUsers(final User... users) {
        UserMapper mapper = (UserMapper) Proxy.newProxyInstance(
                RemediationSqliTest.class.getClassLoader(), new Class<?>[]{UserMapper.class},
                (proxy, method, args) -> {
                    if (method.getDeclaringClass() == Object.class) {
                        return objectMethod(proxy, method, args);
                    }
                    if (method.getReturnType() == List.class) {
                        return new ArrayList<User>(Arrays.asList(users));
                    }
                    return users.length == 0 ? null : users[0];
                });
        SQLI controller = new SQLI();
        ReflectionTestUtils.setField(controller, "userMapper", mapper);
        return controller;
    }

    private static MockHttpServletRequest requestAs(String name, String... roles) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        if (name != null) {
            final String n = name;
            req.setUserPrincipal(() -> n);
        }
        for (String r : roles) {
            req.addUserRole(r);
        }
        return req;
    }

    @Test
    public void anonymousCallerGetsNoUserRecords() {
        SQLI c = controllerWithUsers(user(1, "joychou"));
        assertTrue(c.mybatisVuln02("joy", requestAs(null)).isEmpty());
        assertTrue(c.mybatisVuln01("joychou", requestAs(null)).isEmpty());
        assertNull(c.mybatisSec01("joychou", requestAs(null)));
        assertNull(c.mybatisSec02(1, requestAs(null)));
    }

    @Test
    public void callerCannotReadOtherUsersRecords() {
        SQLI c = controllerWithUsers(user(1, "joychou"), user(2, "admin"));
        List<User> res = c.mybatisVuln02("o", requestAs("joychou", "USER"));
        assertEquals(1, res.size());
        assertEquals("joychou", res.get(0).getUsername());
        assertNull(controllerWithUsers(user(2, "admin")).mybatisSec01("admin", requestAs("joychou", "USER")));
        assertNull(controllerWithUsers(user(2, "admin")).mybatisSec02(2, requestAs("joychou", "USER")));
    }

    @Test
    public void ownerAndAdminCanStillReadRecords() {
        SQLI c = controllerWithUsers(user(1, "joychou"));
        assertEquals(1, c.mybatisVuln02("joy", requestAs("joychou", "USER")).size());
        assertEquals("joychou", c.mybatisSec01("joychou", requestAs("joychou", "USER")).getUsername());
        assertEquals(1, c.mybatisVuln01("joychou", requestAs("admin", "USER", "ADMIN")).size());
        assertEquals("joychou", c.mybatisSec02(1, requestAs("admin", "USER", "ADMIN")).getUsername());
    }
}
