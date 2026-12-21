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
     * Fix: the template source is a fixed constant; the user supplied value is only
     * passed as a context variable and is never parsed as Velocity template code.
     *
     * @param template user supplied value (treated as data)
     */
    @GetMapping("/velocity")
    public void velocity(String template) {
        render(template);
    }

    static final String FIXED_TEMPLATE =
            "input: $userInput, author: $author, address: $address, phone: $phone";

    static String render(String userInput) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("userInput", userInput == null ? "" : userInput);
        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
        return swOut.toString();
    }
}
