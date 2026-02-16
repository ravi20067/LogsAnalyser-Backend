package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.DeviceResponse;
import com.security.LogsAnalyser.Enum.DeviceType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface DeviceResponseRepo extends MongoRepository<DeviceResponse, ObjectId> {
    Optional<DeviceResponse>
    findByDeviceTypeAndAttackType(DeviceType deviceType, String attackType);
    List<DeviceResponse>
    findByDeviceType(DeviceType deviceType);
}
