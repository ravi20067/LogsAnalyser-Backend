package com.security.LogsAnalyser.Service;



import org.springframework.context.annotation.Bean;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.Map;
@Service
public class CaptchaService {

    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }

    public boolean verifyCaptcha(String token) {

        String url = "https://www.google.com/recaptcha/api/siteverify";

        MultiValueMap<String, String> map = new LinkedMultiValueMap<>();
        map.add("secret", "6LcOb2ssAAAAAIEwXYOii-yyXm0BhRCBNmU4fSs1");
        map.add("response", token);

        RestTemplate restTemplate = new RestTemplate();
        Map response = restTemplate.postForObject(url, map, Map.class);

        return (Boolean) response.get("success");
    }

}

