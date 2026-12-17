package org.joychou.controller;


import org.apache.velocity.VelocityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.apache.velocity.app.Velocity;

import java.io.StringWriter;

@RestController
@RequestMapping("/ssti")
public class SSTI {

    private static final String FIXED_TEMPLATE =
            "Author: $author, Address: $address, Phone: $phone, Input: $input";

    /**
     * SSTI of Java velocity. The latest Velocity version still has this problem.
     * The user supplied value is never parsed as a template: it is bound as a
     * context variable to a fixed, server-side template, so it is rendered as
     * plain data.
     *
     * @param template user supplied text (treated as data only)
     */
    @GetMapping("/velocity")
    public void velocity(String template) {
        render(template);
    }

    /**
     * Renders the fixed template with the user data bound as a context variable.
     */
    String render(String userInput) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");
        context.put("input", userInput == null ? "" : userInput);

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
        return swOut.toString();
    }
}
