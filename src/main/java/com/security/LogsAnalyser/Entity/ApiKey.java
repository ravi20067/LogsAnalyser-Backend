package com.security.LogsAnalyser.Entity;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.LocalDateTime;

@Document(collection = "api_key")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class ApiKey {
    @Id
    private String id;
    private String apiKey;
    private String secretKey;
    private LocalDateTime createdAt;
    private String email;
}
