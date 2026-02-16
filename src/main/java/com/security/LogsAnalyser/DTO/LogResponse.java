package com.security.LogsAnalyser.DTO;


import com.security.LogsAnalyser.Enum.DeviceType;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Builder
public class LogResponse {

    private String id;
    private String fileId;
    private String fileName;
    private DeviceType deviceType;
    private long size;
    private LocalDateTime uploadedAt;

    private String analysisStatus;   // Future use
    private Double riskScore;        // Future use
}
