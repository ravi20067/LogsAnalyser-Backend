package com.security.LogsAnalyser.AnalyserComponent;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class Indicator {
    private String type;
    private String value;
    private SeverityLevel severity;
}
