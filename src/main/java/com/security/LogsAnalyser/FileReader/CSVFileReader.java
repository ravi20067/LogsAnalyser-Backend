package com.security.LogsAnalyser.FileReader;


import com.security.LogsAnalyser.Entity.DeviceResponse;
import com.security.LogsAnalyser.Enum.String;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Enum.LevelOfAttack;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class CSVFileReader {
    private static java.lang.String filePath = "src/main/resources/response/dataset.csv";

    public static List<DeviceResponse> fetchAllDeviceResponse() {
        List<DeviceResponse> responses = new ArrayList<>();
        int noOfLines = 0;
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))){
            java.lang.String line;
            boolean firstLine = true;
            while ((line = br.readLine()) != null){
                if (firstLine) {  // Skip header
                    firstLine = false;
                    continue;
                }

                java.lang.String[] data = line.split(",");
                if (data.length >= 5){
                    DeviceType deviceType = DeviceType.valueOf(data[0]);
                    DeviceResponse deviceResponse = new DeviceResponse(
                            deviceType,
                            data[1].trim().toUpperCase(),
                            data[2],
                            LevelOfAttack.valueOf(data[3].trim().toUpperCase()),
                            java.lang.String.join(",",
                                    java.util.Arrays.copyOfRange(data, 4, data.length))
                    );
                    responses.add(deviceResponse);
                    noOfLines++;
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
        return responses;
    }
}
