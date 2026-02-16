package com.security.LogsAnalyser.Service;

import com.security.LogsAnalyser.Entity.ApiKey;
import com.security.LogsAnalyser.Repository.ApiKeyRepo;
import org.bson.types.ObjectId;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

@Service
public class ApiKeyService {
    @Autowired
    private ApiKeyRepo repository;

    // 1️⃣ Generate API Key
    public ApiKey generateKey(String username) {

        // delete old key if exists
        repository.findByEmail(username)
                .ifPresent(existing -> repository.delete(existing));

        ApiKey apiKey = ApiKey.builder()
                .apiKey("cs_live_" + UUID.randomUUID().toString().replace("-", ""))
                .secretKey("cs_secret_" + UUID.randomUUID().toString().replace("-", "") + UUID.randomUUID())
                .email(username)
                .createdAt(LocalDateTime.now())
                .build();

        return repository.save(apiKey);
    }

    // 2️⃣ Get My Key
    public ApiKey getMyKey(String username) {
        return repository.findByEmail(username)
                .orElse(null);
    }

    // 3️⃣ Delete Key
    public void deleteKey(String id, String username) {
        ApiKey key = repository.findById(id)
                .orElseThrow(() -> new RuntimeException("Key not found"));

        if (!key.getEmail().equals(username)) {
            throw new RuntimeException("Unauthorized deletion");
        }

        repository.delete(key);
    }

    // 4️⃣ Get All Keys (Admin)
    public List<ApiKey> getAllKeys() {
        return repository.findAll();
    }

    public boolean validateKeys(String apiKey, String secretKey) {
        return repository
                .findByApiKeyAndSecretKey(apiKey, secretKey)
                .isPresent();
    }
}
