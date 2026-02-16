package com.security.LogsAnalyser.Service;

import com.security.LogsAnalyser.Entity.LogMetadata;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Repository.LogMetadataRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.mongodb.gridfs.GridFsTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.List;

@Service
public class LogService {

    @Autowired
    private GridFsTemplate gridFsTemplate;

    @Autowired
    private LogMetadataRepository metadataRepository;

    public LogMetadata uploadLog(MultipartFile file, DeviceType deviceType, String email) throws IOException {

        var fileId = gridFsTemplate.store(
                file.getInputStream(),
                file.getOriginalFilename(),
                file.getContentType()
        );

        // Save metadata
        LogMetadata metadata = LogMetadata.builder()
                .fileId(fileId.toString())
                .fileName(file.getOriginalFilename())
                .deviceType(deviceType)
                .contentType(file.getContentType())
                .size(file.getSize())
                .uploadedBy(email)
                .uploadedAt(LocalDateTime.now())
                .status("Analyzed")
                .build();

        return metadataRepository.save(metadata);
    }
    public List<LogMetadata> getUserLogs(String username) {
        return metadataRepository.findByUploadedBy(username);
    }
}

