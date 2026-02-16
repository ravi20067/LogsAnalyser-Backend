package com.security.LogsAnalyser.AnalyserComponent;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
public class KillChainStage {
    private Stage stage;
    private String desc;
    private KillChainStatus status;
}
