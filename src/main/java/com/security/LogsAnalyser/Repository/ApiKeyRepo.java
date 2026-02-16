package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.ApiKey;
import com.security.LogsAnalyser.Entity.DeviceResponse;
import com.security.LogsAnalyser.Enum.DeviceType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface ApiKeyRepo extends MongoRepository<ApiKey, String> {
    Optional<ApiKey> findByEmail(String email);
    Optional<ApiKey> findByApiKeyAndSecretKey(String apiKey, String secretKey);
}
