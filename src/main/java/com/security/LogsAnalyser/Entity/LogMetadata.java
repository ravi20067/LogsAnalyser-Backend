package com.security.LogsAnalyser.Entity;

import com.security.LogsAnalyser.Enum.DeviceType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.LocalDateTime;

@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
@Document(collection = "log_metadata")
public class LogMetadata {
    @Id
    private String id;

    private String fileId;        // GridFS file ID
    private String fileName;
    private DeviceType deviceType;
    private String contentType;
    private long size;
    private String uploadedBy;
    private LocalDateTime uploadedAt;
    private String status;
}
