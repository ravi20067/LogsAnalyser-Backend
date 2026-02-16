package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.AndroidLog;
import com.security.LogsAnalyser.Entity.User;
import com.security.LogsAnalyser.Enum.AndroidAttackType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AndroidLogRepo extends MongoRepository<AndroidLog, ObjectId> {
    boolean existsByDate(String date);
    boolean existsByTime(String time);
    boolean existsByPid(int pid);
    boolean existsByTid(int tid);
    boolean existsByLevel(String level);
    boolean existsByTag(String tag);
    boolean existsByMessage(String message);
    boolean existsByAttackType(AndroidAttackType attackType);
    List<AndroidLog> findByDate(String date);
    List<AndroidLog> findByTime(String time);
    List<AndroidLog> findByPid(int pid);
    List<AndroidLog> findByTid(int tid);
    List<AndroidLog> findByLevel(String level);
    List<AndroidLog> findByTag(String tag);
    List<AndroidLog> findByMessage(String message);
    List<AndroidLog> findByAttackType(AndroidAttackType attackType);
}
