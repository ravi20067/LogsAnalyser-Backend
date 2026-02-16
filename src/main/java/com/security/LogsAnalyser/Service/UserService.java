package com.security.LogsAnalyser.Service;

import com.security.LogsAnalyser.DTO.UserResponse;
import com.security.LogsAnalyser.Entity.User;
import com.security.LogsAnalyser.Enum.AuthType;
import com.security.LogsAnalyser.Exception.CustomException;
import com.security.LogsAnalyser.Repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

@Component
public class UserService {
    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    public void addUser(User user) {
        user.setName(user.getEmail().split("@")[0]);
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setRoles(List.of("USER"));
        user.setAuthType(AuthType.PASSWORD);
        userRepository.save(user);
    }

    public Optional<User> findByEmail(String email) {
        return userRepository.findByEmail(email);
    }


    public void createUserIfNotExists(String email) {
        User user = userRepository.findByEmail(email).orElseThrow();

        if (user == null){
            user.setEmail(email);
            user.setPassword("jgfhghuy");
            addUser(user);
        }
    }

    public UserResponse getUserByEmail(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        return new UserResponse(
                user.getId(),
                user.getName(),
                user.getEmail(),
                "CYBER_ANAlYST"
        );
    }

    public void updateName(String email, String newName) throws CustomException {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new CustomException("Passwords do not match"));


        user.setName(newName);
        userRepository.save(user);
    }
    public void updatePassword(String email,
                               String currentPassword,
                               String newPassword,
                               String confirmPassword) throws CustomException {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new CustomException("User not found"));

        // 1️⃣ Check current password
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            throw new CustomException("Current password is incorrect");
        }

        // 2️⃣ Check confirm password
        if (!newPassword.equals(confirmPassword)) {
            throw new CustomException("Passwords do not match");
        }

        // 3️⃣ Encode new password
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
    }
}
