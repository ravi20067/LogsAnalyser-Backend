package com.security.LogsAnalyser.Controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/test")
public class TestController {

    @GetMapping("/user")
    public String user() {
        return "User API working";
    }

    @GetMapping("/admin")
    public String admin() {
        return "Admin API working";
    }
}

