package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.DTO.LoginRequest;
import com.security.LogsAnalyser.DTO.RegisterDto;
import com.security.LogsAnalyser.Entity.User;
import com.security.LogsAnalyser.Security.JwtService;
import com.security.LogsAnalyser.Service.CaptchaService;
import com.security.LogsAnalyser.Service.OTPService;
import com.security.LogsAnalyser.Service.UserService;
import io.jsonwebtoken.io.IOException;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    OTPService otpService;

    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    UserService userService;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private CaptchaService captchaService;


    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        Authentication authentication =
                authenticationManager.authenticate(
                        new UsernamePasswordAuthenticationToken(
                                request.getEmail(),
                                request.getPassword()
                        )
                );
        UserDetails userDetails =
                (UserDetails) authentication.getPrincipal();
        System.out.println(userDetails);
        String token = jwtService.generateToken(userDetails);

        return ResponseEntity.ok(Map.of("token", token));
    }

    @PostMapping("/send-otp")
    public ResponseEntity<?> sendOtp(@RequestBody Map<String, String> request) {
        String email = request.get("email");
        String capchatoken = request.get("captchaToken");
        if (captchaService.verifyCaptcha(capchatoken)) {

            otpService.saveOtp(email);
            return ResponseEntity.ok("Otp sent");

        }
        return ResponseEntity.badRequest().body("Invalid capcha");

    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterDto userDto) throws Exception {
        if (otpService.verifyOtp(userDto.getEmail(), userDto.getOtp())) {
            User user = new User();
            user.setName(userDto.getName());
            user.setEmail(userDto.getEmail());
            user.setPassword(userDto.getPassword());
            userService.addUser(user);
            return ResponseEntity.ok("Registerd");
        }
        return ResponseEntity.badRequest().body("Invalid Otp or Captcha Verification Failed");
    }
    @GetMapping("/oauth/success")
    public void oauthSuccess(HttpServletResponse response,
                             Authentication authentication) throws IOException, java.io.IOException {

        OAuth2User user = (OAuth2User) authentication.getPrincipal();

        String email = user.getAttribute("email");

        // Create user if not exists
        userService.createUserIfNotExists(email);
        UserDetails userDetails =
                (UserDetails) authentication.getPrincipal();
        System.out.println(userDetails);

        String token = jwtService.generateToken(userDetails);

        response.sendRedirect("http://localhost:8080/oauth-success?token=" + token);
    }
}
