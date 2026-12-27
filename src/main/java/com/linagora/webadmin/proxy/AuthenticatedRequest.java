/********************************************************************
 *  Webadmin Proxy                                                   *
 *                                                                   *
 *  Copyright (C) 2025 Linagora                                      *
 *                                                                   *
 *  This program is free software: you can redistribute it and/or   *
 *  modify it under the terms of the GNU Affero General Public       *
 *  License as published by the Free Software Foundation, either     *
 *  version 3 of the License, or (at your option) any later version. *
 *                                                                   *
 *  https://www.gnu.org/licenses/agpl-3.0.en.html                   *
 ********************************************************************/

package com.linagora.webadmin.proxy;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import reactor.core.publisher.Mono;

public record AuthenticatedRequest(String user, String clientId, ClientConfiguration clientConfiguration,
                                    Userinfo userInfo, Optional<String> sessionId, Optional<Instant> expiresAt) {

    public AuthenticatedRequest(String user, String clientId, ClientConfiguration clientConfiguration,
                                Userinfo userInfo, Optional<String> sessionId) {
        this(user, clientId, clientConfiguration, userInfo, sessionId, Optional.empty());
    }

    public Mono<Void> checkUserAuthorized() {
        List<String> authorizedUsers = clientConfiguration.authorizedUsers();
        if (authorizedUsers.isEmpty()) {
            return Mono.empty();
        }
        if (authorizedUsers.contains(user)) {
            return Mono.empty();
        }
        return Mono.error(new AccessForbiddenException(
            "User '" + user + "' is not in the authorized users list for client '" + clientId + "'"));
    }
}
