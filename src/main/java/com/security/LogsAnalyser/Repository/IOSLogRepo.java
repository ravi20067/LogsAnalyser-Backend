package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.IOSLog;
import com.security.LogsAnalyser.Enum.IOSAttackType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface IOSLogRepo extends MongoRepository<IOSLog, ObjectId> {
    boolean existsByMonth(String month);
    boolean existsByDay(int day);
    boolean existsByTime(String time);
    boolean existsByDevice(String device);
    boolean existsByProcess(String process);
    boolean existsByPid(int pid);
    boolean existsByLevel(String level);
    boolean existsByMessage(String message);
    boolean existsByAttackType(IOSAttackType attackType);

    // FIND
    List<IOSLog> findByMonth(String month);
    List<IOSLog> findByDay(int day);
    List<IOSLog> findByTime(String time);
    List<IOSLog> findByDevice(String device);
    List<IOSLog> findByProcess(String process);
    List<IOSLog> findByPid(int pid);
    List<IOSLog> findByLevel(String level);
    List<IOSLog> findByMessage(String message);
    List<IOSLog> findByAttackType(IOSAttackType attackType);
}
