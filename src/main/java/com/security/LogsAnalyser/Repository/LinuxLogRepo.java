package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.LinuxLog;
import com.security.LogsAnalyser.Enum.LinuxAttackType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface LinuxLogRepo extends MongoRepository<LinuxLog, ObjectId> {
    boolean existsByDate(String date);
    boolean existsByTime(String time);
    boolean existsByHost(String host);
    boolean existsByService(String service);
    boolean existsByMessage(String message);
    boolean existsBySourceIp(String sourceIp);
    boolean existsByUsername(String username);
    boolean existsByProcess(String process);
    boolean existsByFilePath(String filePath);
    boolean existsByAttackType(LinuxAttackType attackType);

    // FIND
    List<LinuxLog> findByDate(String date);
    List<LinuxLog> findByTime(String time);
    List<LinuxLog> findByHost(String host);
    List<LinuxLog> findByService(String service);
    List<LinuxLog> findByMessage(String message);
    List<LinuxLog> findBySourceIp(String sourceIp);
    List<LinuxLog> findByUsername(String username);
    List<LinuxLog> findByProcess(String process);
    List<LinuxLog> findByFilePath(String filePath);
    List<LinuxLog> findByAttackType(LinuxAttackType attackType);
}
