package org.joychou.controller;

import org.joychou.dao.User;
import org.joychou.mapper.UserMapper;
import org.junit.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.security.Principal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

public class RemediationIdorTest {

    private static MockHttpServletRequest requestAs(final String name) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        if (name != null) {
            req.setUserPrincipal(new Principal() {
                @Override
                public String getName() {
                    return name;
                }
            });
        }
        return req;
    }

    private static User user(String name, String password) {
        User u = new User();
        u.setId(1);
        u.setUsername(name);
        u.setPassword(password);
        return u;
    }

    private static SQLI controllerWithMapper() throws Exception {
        UserMapper mapper = (UserMapper) Proxy.newProxyInstance(
                UserMapper.class.getClassLoader(), new Class<?>[]{UserMapper.class},
                (proxy, method, args) -> {
                    String name = (String) args[0];
                    if ("findByUserName".equals(method.getName())) {
                        return user(name, "secret-hash");
                    }
                    // like-style lookups may return other users too
                    List<User> rows = new ArrayList<>(Arrays.asList(
                            user(name, "secret-hash"), user(name + "x", "other-hash")));
                    return rows;
                });
        SQLI controller = new SQLI();
        Field f = SQLI.class.getDeclaredField("userMapper");
        f.setAccessible(true);
        f.set(controller, mapper);
        return controller;
    }

    @Test
    public void otherUsersRecordIsRejected() {
        try {
            SQLI.authorizedUsername(requestAs("joychou"), "admin");
            fail("expected forbidden");
        } catch (SQLI.AccessException e) {
            assertEquals(HttpStatus.FORBIDDEN, e.getStatus());
        }
    }

    @Test
    public void anonymousIsRejected() {
        try {
            SQLI.authorizedUsername(requestAs(null), "joychou");
            fail("expected unauthorized");
        } catch (SQLI.AccessException e) {
            assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
        }
    }

    @Test
    public void ownRecordIsAllowed() {
        assertEquals("joychou", SQLI.authorizedUsername(requestAs("joychou"), "joychou"));
    }

    @Test
    public void mybatisSec01ReturnsOwnRecordWithoutPassword() throws Exception {
        User u = controllerWithMapper().mybatisSec01("joychou", requestAs("joychou"));
        assertEquals("joychou", u.getUsername());
        assertNull(u.getPassword());
    }

    @Test(expected = SQLI.AccessException.class)
    public void mybatisSec01RejectsOtherUser() throws Exception {
        controllerWithMapper().mybatisSec01("admin", requestAs("joychou"));
    }

    @Test
    public void mybatisVuln02KeepsOnlyOwnRowWithoutPassword() throws Exception {
        List<User> rows = controllerWithMapper().mybatisVuln02("joychou", requestAs("joychou"));
        assertEquals(1, rows.size());
        assertEquals("joychou", rows.get(0).getUsername());
        assertNull(rows.get(0).getPassword());
    }

    @Test(expected = SQLI.AccessException.class)
    public void mybatisVuln01RejectsOtherUser() throws Exception {
        controllerWithMapper().mybatisVuln01("admin", requestAs("joychou"));
    }

    @Test(expected = SQLI.AccessException.class)
    public void jdbcSecRejectsOtherUser() throws Exception {
        controllerWithMapper().jdbc_sqli_sec("admin", requestAs("joychou"));
    }
}
