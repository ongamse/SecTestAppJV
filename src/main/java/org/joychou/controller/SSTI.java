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

    /**
     * SSTI of Java velocity. The latest Velocity version still has this problem.
     * Fix method: the request parameter is never parsed as a template. It is only
     * bound as a context variable of a fixed, server-side template, and Velocity
     * does not re-evaluate the value of a context variable.
     *
     * @param template user supplied text (treated as plain data)
     */
    @GetMapping("/velocity")
    public void velocity(String template) {
        render(template);
    }

    /**
     * Fixed server-side template. Attacker-controlled text must never be placed here.
     */
    private static final String FIXED_TEMPLATE =
            "author: $author, address: $address, phone: $phone, template: $template";

    static String render(String userInput) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");
        context.put("template", userInput == null ? "" : userInput);

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
        return swOut.toString();
    }
}
