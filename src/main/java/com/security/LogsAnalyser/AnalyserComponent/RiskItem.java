package com.security.LogsAnalyser.AnalyserComponent;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
public class RiskItem {
    private String name;
    private int value;
    private String color;
}
