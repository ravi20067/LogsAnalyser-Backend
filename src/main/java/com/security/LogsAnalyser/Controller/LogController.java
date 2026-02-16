package com.security.LogsAnalyser.Controller;

import com.security.LogsAnalyser.DTO.LogResponse;
import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Entity.LogMetadata;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Model.Model;
import com.security.LogsAnalyser.Security.JwtService;
import com.security.LogsAnalyser.Service.LogService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.InputStreamResource;
import org.springframework.data.mongodb.gridfs.GridFsTemplate;
import org.springframework.data.mongodb.gridfs.GridFsResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/api/logs")
public class LogController {

    @Autowired
    private LogService logService;
    @Autowired
    private  GridFsTemplate gridFsTemplate;
    @Autowired
    private Model model;
    @Autowired
    private JwtService jwtService;

    // 🔥 Upload
    @PostMapping("/{deviceType}/upload")
    public ResponseEntity<LogMetadata> uploadLog(
            @PathVariable DeviceType deviceType,
            @RequestParam("file") MultipartFile file,
            Authentication authentication
    ) throws Exception {

        String username = authentication.getName();

        LogMetadata metadata = logService.uploadLog(file, deviceType, username);

        AnalysisResponse analysisResponse = model.analyzeAndSave(file, metadata.getFileId(), deviceType,username);

        return ResponseEntity.ok(metadata);
    }

    // 🔥 Download
    @GetMapping("/download/{fileId}")
    public ResponseEntity<InputStreamResource> downloadFile(@PathVariable String fileId) throws IOException {

        var file = gridFsTemplate.findOne(
                new org.springframework.data.mongodb.core.query.Query(
                        org.springframework.data.mongodb.core.query.Criteria.where("_id").is(fileId)
                )
        );

        GridFsResource resource = gridFsTemplate.getResource(file);

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + resource.getFilename() + "\"")
                .body(new InputStreamResource(resource.getInputStream()));
    }
    @GetMapping("/my")
    public ResponseEntity<List<LogResponse>> getMyLogs() {

        // 🔥 Extract user from JWT
        Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();

        String username = authentication.getName();

        List<LogMetadata> logs = logService.getUserLogs(username);

        return ResponseEntity.ok(
                logs.stream()
                        .map(log -> LogResponse.builder()
                                .id(log.getId())
                                .fileId(log.getFileId())
                                .fileName(log.getFileName())
                                .deviceType(log.getDeviceType())
                                .size(log.getSize())
                                .uploadedAt(log.getUploadedAt())
                                .analysisStatus(log.getStatus())  // Example
                                .riskScore(null)
                                .build()
                        )
                        .toList()
        );
    }

}
