package com.security.LogsAnalyser.Service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Service
public class OTPService {

    public static final String BRAND_NAME = "CYBERSHIELD";
    public static final String COMPANY_NAME = "CYBERSHIELD Corp";
    public static final String COMPANY_ADDRESS = "Cyber Tower, Sector 62, Noida, India";

    // 🔹 Support
    public static final String SUPPORT_EMAIL = "support@cybershield.com";

    // 🔹 URLs
    public static final String BASE_URL = "https://cybershield.com";
    public static final String SECURE_ACCOUNT_URL = BASE_URL + "/security";
    public static final String PRIVACY_POLICY_URL = BASE_URL + "/privacy";
    public static final String HELP_CENTER_URL = BASE_URL + "/help";

    // 🔹 Security
    public static final int OTP_EXPIRY_MINUTES = 5;
    public static final int MAX_LOGIN_ATTEMPTS = 5;

    // 🔹 System
    public static final String SYSTEM_VERSION = "v2.1.0";
    public static final String ENGINE_NAME = "AI-Powered Kill Chain Analyzer";

    private static final int OTP_TTL_MINUTES = 5;

    private static String location = "India";
    private static String device = "Chrome on Windows";
    private static String ipAddress = "127.0.0.1";

    @Autowired
    private RedisTemplate<String, Object> redisTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private EmailService emailService;

    public String generateOtp() {
        return String.valueOf(100000 + new SecureRandom().nextInt(900000));
    }

    public void saveOtp(String email) {


        String key = "OTP:" + email;

        Map<String, Object> data =
                (Map<String, Object>) redisTemplate.opsForValue().get(key);

        if(data != null){
            throw new RuntimeException("Otp already sent");
        }
        String otp = generateOtp();

        String hashedOtp = passwordEncoder.encode(otp);

        Map<String, Object> value = new HashMap<>();
        value.put("otp", hashedOtp);
        value.put("attempts", 0);

        redisTemplate.opsForValue()
                .set(key, value, OTP_TTL_MINUTES, TimeUnit.MINUTES);
        emailService.sendOtpEmail(
                email,
                Integer.parseInt(otp),
                BRAND_NAME,
                String.valueOf(OTP_EXPIRY_MINUTES),
                location,
                device,
                ipAddress,
                SUPPORT_EMAIL,
                COMPANY_NAME,
                COMPANY_ADDRESS,
                SECURE_ACCOUNT_URL,
                PRIVACY_POLICY_URL,
                HELP_CENTER_URL
                );
    }

    public boolean verifyOtp(String email, String inputOtp) {

        String key = "OTP:" + email;

        Map<String, Object> data =
                (Map<String, Object>) redisTemplate.opsForValue().get(key);

        if (data == null)
            return false;

        int attempts = (int) data.get("attempts");

        if (attempts >= 3) {
            redisTemplate.delete(key);
            throw new RuntimeException("Too many attempts");
        }

        String hashedOtp = (String) data.get("otp");

        if (!passwordEncoder.matches(inputOtp, hashedOtp)) {
            data.put("attempts", attempts + 1);
            redisTemplate.opsForValue().set(key, data);
            throw new RuntimeException("Invalid OTP");
        }

        redisTemplate.delete(key);
        return true;
    }
}

