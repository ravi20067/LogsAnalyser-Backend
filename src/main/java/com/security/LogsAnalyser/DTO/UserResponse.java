package com.security.LogsAnalyser.DTO;

import lombok.AllArgsConstructor;
import lombok.Data;
import org.bson.types.ObjectId;

@Data
@AllArgsConstructor
public class UserResponse {
    private ObjectId id;
    private String name;
    private String email;
    private String role;
}
