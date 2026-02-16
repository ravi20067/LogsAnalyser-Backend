package com.security.LogsAnalyser.AnalyserComponent;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
public class AffectedArea {
    private String area;
    private int impact;
}
