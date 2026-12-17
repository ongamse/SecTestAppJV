package org.joychou.controller;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.security.Principal;

public class SQLIAuthorizationTest {

    private static MockHttpServletRequest requestAs(final String name, String... roles) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setUserPrincipal(new Principal() {
            @Override
            public String getName() {
                return name;
            }
        });
        for (String role : roles) {
            request.addUserRole(role);
        }
        return request;
    }

    @Test
    public void ownerMayReferenceOwnRecord() {
        SQLI.authorizeUserReference(requestAs("joychou", "USER"), "joychou");
    }

    @Test
    public void adminMayReferenceAnyRecord() {
        SQLI.authorizeUserReference(requestAs("admin", "USER", "ADMIN"), "joychou");
    }

    @Test(expected = SQLI.ForbiddenReferenceException.class)
    public void otherUserRecordIsRejected() {
        SQLI.authorizeUserReference(requestAs("joychou", "USER"), "admin");
    }

    @Test(expected = SQLI.ForbiddenReferenceException.class)
    public void unauthenticatedRequestIsRejected() {
        SQLI.authorizeUserReference(new MockHttpServletRequest(), "joychou");
    }

    @Test(expected = SQLI.ForbiddenReferenceException.class)
    public void nullReferenceIsRejected() {
        SQLI.authorizeUserReference(requestAs("joychou", "USER"), null);
    }
}
