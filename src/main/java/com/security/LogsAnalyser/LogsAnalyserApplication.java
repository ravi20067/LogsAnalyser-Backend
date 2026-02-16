package com.security.LogsAnalyser;

import com.security.LogsAnalyser.Entity.*;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Model.AnalyzeLogs;
import com.security.LogsAnalyser.Model.Model;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

import java.util.ArrayList;
import java.util.List;


@SpringBootApplication
public class LogsAnalyserApplication {

	public static void main(String[] args) {
		SpringApplication.run(LogsAnalyserApplication.class, args);
	}

	@Bean
	CommandLineRunner runOnStartup(Model model, AnalyzeLogs analyzeLogs) {
		return args -> {

//			NetworkLog networkLog = NetworkLog.builder()
//					.date("Feb 14")
//					.device("switch01")
//					.message("arp: 192.168.1.1 is-at 00:0c:29:aa:bb:cc [ether] on eth0")
//					.service("kernal")
//					.sourceIp("454.415.54")
//					.time("20:15:01")
//					.build();
//			List<NetworkLog> ng = new ArrayList<>();
//			ng.add(networkLog);
//			AndroidLog androidLog = AndroidLog.builder()
//					.date("02-13")
//					.time("23:45:01")
//					.message("--> POST https://api.bank.com/v1/login")
//					.build();
//			List<AndroidLog> al = new ArrayList<>();
//			al.add(androidLog);
//			IOSLog iosLog = IOSLog.builder()
//					.time("23:45:01")
//					.message("API Request POST /v1/login")
//					.build();
//			List<IOSLog> iosLogs = new ArrayList<>();
//			iosLogs.add(iosLog);
//			LinuxLog linuxLog =LinuxLog.builder()
//					.time("13:55:01")
//					.message("Accepted password for www-data from 203.0.113.190 port 57111 ssh2")
//					.build();
//			List<LinuxLog> linuxlogs = new ArrayList<>();
//			linuxlogs.add(linuxLog);
//			WebLog webLog = WebLog.builder()
//					.url("/login")
//					.timestamp("13/Feb/2026:13:00:01 +0000")
//					.build();
//			List<WebLog> webLogs = new ArrayList<>();
//			webLogs.add(webLog);
//			AnalysisResponse analysisResponse = model.networkLogsAnalyzerOptimized(ng);
//			System.out.println(analysisResponse);
//			analysisResponse = model.androidLogsAnalyzerOptimized(al);
//			System.out.println(analysisResponse);
//			analysisResponse = model.iosLogsAnalyzerOptimized(iosLogs);
//			System.out.println(analysisResponse);
//			analysisResponse = model.linuxLogsAnalyzerOptimized(linuxlogs);
//			System.out.println(analysisResponse);
//			analysisResponse = model.weblogLogsAnalyzerOptimized(webLogs);
//			System.out.println(analysisResponse);
		};
	}
}
