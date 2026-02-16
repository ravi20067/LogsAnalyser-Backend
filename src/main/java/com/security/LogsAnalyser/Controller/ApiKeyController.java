package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.Entity.ApiKey;
import com.security.LogsAnalyser.Service.ApiKeyService;
import lombok.RequiredArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/keys")
@RequiredArgsConstructor
public class ApiKeyController {

    private final ApiKeyService apiKeyService;

    // 1️⃣ Generate API Key
    @PostMapping("/generate")
    public ResponseEntity<ApiKey> generate(Authentication authentication) {

        String username = authentication.getName();
        ApiKey apiKey = apiKeyService.generateKey(username);

        return ResponseEntity.ok(apiKey);
    }

    // 2️⃣ Get My API Key
    @GetMapping("/my")
    public ResponseEntity<?> getMyKey(Authentication authentication) {

        String username = authentication.getName();
        ApiKey apiKey = apiKeyService.getMyKey(username);

        if (apiKey == null) {
            return ResponseEntity
                    .status(404)
                    .body("No API key found");
        }

        return ResponseEntity.ok(apiKey);
    }

    // 3️⃣ Delete API Key
    @DeleteMapping("/{id}")
    public ResponseEntity<String> deleteKey(
            @PathVariable("id")String id,
            Authentication authentication
    ) {

        String username = authentication.getName();
        apiKeyService.deleteKey(id, username);

        return ResponseEntity.ok("API Key deleted successfully");
    }

    // 4️⃣ Get All Keys (Admin Only)
    @GetMapping("/all")
    public ResponseEntity<List<ApiKey>> getAllKeys() {

        List<ApiKey> keys = apiKeyService.getAllKeys();
        return ResponseEntity.ok(keys);
    }
}

