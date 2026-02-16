package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Entity.WebLog;
import com.security.LogsAnalyser.Service.ApiKeyService;
import com.security.LogsAnalyser.Service.AnalysisResponseService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/services")
public class PublicApiController {

    @Autowired
    private ApiKeyService apiKeyService;

    @Autowired
    private AnalysisResponseService analysisResponseService;

    @GetMapping("/{apiKey}/{secretKey}")
    public ResponseEntity<?> getAnalysis(
            @PathVariable String apiKey,
            @PathVariable String secretKey,
            @RequestBody WebLog webLog
            ) {

        // 🔐 Validate API key
        boolean valid = apiKeyService.validateKeys(apiKey, secretKey);

        if (!valid) {
            return ResponseEntity
                    .status(401)
                    .body("Invalid API credentials");
        }
        AnalysisResponse response = analysisResponseService.getAnalysis(webLog);

        return ResponseEntity.ok(response);
    }
}
