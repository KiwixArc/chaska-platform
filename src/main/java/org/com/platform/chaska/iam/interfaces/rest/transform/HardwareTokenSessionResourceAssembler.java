package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.commands.OpenHardwareTokenSessionCommand;
import org.com.platform.chaska.iam.domain.model.entities.HardwareTokenSession;
import org.com.platform.chaska.iam.interfaces.rest.resources.HardwareTokenSessionResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.OpenHardwareTokenSessionResource;

public final class HardwareTokenSessionResourceAssembler {

    private HardwareTokenSessionResourceAssembler() {
    }

    public static OpenHardwareTokenSessionCommand toCommandFromResource(OpenHardwareTokenSessionResource resource) {
        return new OpenHardwareTokenSessionCommand(
                resource.accountId(),
                resource.wsConnectionId(),
                resource.isCardInserted(),
                resource.readerName()
        );
    }

    public static HardwareTokenSessionResource toResourceFromEntity(HardwareTokenSession entity) {
        return new HardwareTokenSessionResource(
                entity.getSessionId(),
                entity.getAccount() != null ? entity.getAccount().getAccountId() : null,
                entity.getWsConnectionId(),
                entity.getReaderName(),
                entity.getLastHeartbeat(),
                entity.getIsCardInserted()
        );
    }
}

