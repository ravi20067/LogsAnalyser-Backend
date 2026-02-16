package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.DTO.UpdateNameRequest;
import com.security.LogsAnalyser.DTO.UpdatePasswordRequest;
import com.security.LogsAnalyser.DTO.UserResponse;
import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Service.AnalysisResponseService;
import com.security.LogsAnalyser.Service.UserService;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {

    @Autowired
    private UserService userService;

    @Autowired
    AnalysisResponseService analysisResponseService;

    @GetMapping("/me")
    public ResponseEntity<UserResponse> getCurrentUser(Authentication authentication) {

        String email = authentication.getName(); // JWT se email aayega
        UserResponse user = userService.getUserByEmail(email);

        return ResponseEntity.ok(user);
    }
    @GetMapping("/analysis/{fileId}")
    public AnalysisResponse getanalysisresponse(
            @PathVariable("fileId") String fileId ,
            Authentication authentication
            ){
        String username = authentication.getName();
        return analysisResponseService.find(username,fileId);

    }
    @PutMapping("/profile")
    public ResponseEntity<?> updateName(
            @Valid @RequestBody UpdateNameRequest request,
            Authentication authentication
    ) {

        String email = authentication.getName();
        userService.updateName(email, request.getName());

        return ResponseEntity.ok(Map.of("message", "Name updated successfully"));
    }

    // ✅ Update Password
    @PutMapping("/password")
    public ResponseEntity<?> updatePassword(
            @Valid @RequestBody UpdatePasswordRequest request,
            Authentication authentication
    ) {

        String email = authentication.getName();
        userService.updatePassword(email, request.getCurrentPassword(), request.getNewPassword(), request.getConfirmPassword());

        return ResponseEntity.ok(Map.of("message", "Password updated successfully"));
    }
}
