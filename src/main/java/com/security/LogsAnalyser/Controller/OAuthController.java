package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.Security.JwtService;
import com.security.LogsAnalyser.Service.CustomUserDetailService;
import com.security.LogsAnalyser.Service.UserService;
import io.jsonwebtoken.io.IOException;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OAuthController {

    @Autowired
    UserService userService;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private CustomUserDetailService userDetailService;

    @GetMapping("/oauth/success")
    public void oauthSuccess(HttpServletResponse response,
                             Authentication authentication) throws IOException, java.io.IOException {

        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();

        String email = oAuth2User.getAttribute("email");
        userService.createUserIfNotExists(email);
        UserDetails userDetails = userDetailService.loadUserByUsername(email);
        System.out.println(userDetails);

        String token = jwtService.generateToken(userDetails);

        response.sendRedirect("http://localhost:8080/oauth-success?token=" + token);
    }
}
