package com.security.LogsAnalyser.Entity;

import com.security.LogsAnalyser.Enum.AuthType;
import lombok.Data;
import lombok.NonNull;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "users")
@Data
public class User {

    @Id
    private ObjectId id;
    private String name;

    public User() {

    }

    @Indexed(unique = true)
    @NonNull
    private String email;
    private String password;
    @NonNull
    private AuthType authType;
    private String profileImage;
    private boolean online;
    private LocalDateTime lastSeen;
    private LocalDateTime createdAt;
    private List<String> roles = new ArrayList<>();
}
