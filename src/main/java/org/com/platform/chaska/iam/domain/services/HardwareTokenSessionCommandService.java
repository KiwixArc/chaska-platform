package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.commands.InvalidateHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.commands.UpdateHardwareTokenHeartbeatCommand;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;

import java.util.Optional;

public interface HardwareTokenSessionCommandService {

    Optional<HardwareTokenSession> handle(OpenHardwareTokenSessionCommand command);

    Optional<HardwareTokenSession> handle(UpdateHardwareTokenHeartbeatCommand command);

    void handle(InvalidateHardwareTokenSessionCommand command);
}

